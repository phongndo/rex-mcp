use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_fixture(dir: &Path, bind: SocketAddr) -> Server {
    let exe = dir.join("tailscale");
    fs::write(&exe, r#"#!/bin/sh
set -eu
case "$1 $2" in
  "serve status")
    if test -f "$FIXTURE_DIR/route"; then cat "$FIXTURE_DIR/route"; else echo '{}'; fi
    ;;
  "serve --https=8443")
    printf '{"Foreground":{"test":{"TCP":{"8443":{"HTTPS":true}},"Web":{"test.ts.net:8443":{"Handlers":{"/":{"Proxy":"%s"}}}}}}}\n' "$3" > "$FIXTURE_DIR/status.tmp"
    echo "$PPID" > "$FIXTURE_DIR/worker"
    echo "$$" > "$FIXTURE_DIR/pid"
    mv "$FIXTURE_DIR/status.tmp" "$FIXTURE_DIR/route"
    exec sleep 60
    ;;
  *) echo "unexpected Tailscale command" >&2; exit 1;;
esac
"#).unwrap();
    fs::set_permissions(exe, fs::Permissions::from_mode(0o700)).unwrap();
    let mut path = vec![dir.to_owned()];
    path.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    Server(
        Command::new(env!("CARGO_BIN_EXE_rex-mcp"))
            .args([
                "serve",
                "--tailscale-serve",
                "--tailscale-port",
                "8443",
                "--public-url",
                "https://test.ts.net:8443",
                "--bind",
            ])
            .arg(bind.to_string())
            .arg("--auth-store")
            .arg(dir.join("auth.json"))
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("FIXTURE_DIR", dir)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    )
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for test process"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn occupied_socket_and_existing_route_are_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut server = start_fixture(dir.path(), occupied.local_addr().unwrap());
    assert!(!server.0.wait().unwrap().success());
    assert!(!dir.path().join("pid").exists());

    fs::write(
        dir.path().join("route"),
        r#"{"TCP":{"8443":{"HTTPS":true}}}"#,
    )
    .unwrap();
    let mut server = start_fixture(dir.path(), "127.0.0.1:0".parse().unwrap());
    assert!(!server.0.wait().unwrap().success());
    assert!(!dir.path().join("pid").exists());
}

#[test]
fn foreground_route_follows_server_and_worker_lifetimes() {
    for (signal, helper) in [
        ("-TERM", false),
        ("-KILL", false),
        ("-TERM", true),
        ("-KILL", true),
        ("group-term", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut server = start_fixture(dir.path(), "127.0.0.1:0".parse().unwrap());
        let route = dir.path().join("route");
        wait_until(|| {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "server exited before ready"
            );
            route.exists()
        });
        let config: serde_json::Value = serde_json::from_slice(&fs::read(route).unwrap()).unwrap();
        let url = config
            .pointer("/Foreground/test/Web/test.ts.net:8443/Handlers/~1/Proxy")
            .unwrap()
            .as_str()
            .unwrap();
        let bound: SocketAddr = url.strip_prefix("http://").unwrap().parse().unwrap();
        assert_ne!(bound.port(), 0);
        let mut http = TcpStream::connect_timeout(&bound, Duration::from_secs(5)).unwrap();
        http.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        http.write_all(
            b"GET /.well-known/oauth-protected-resource HTTP/1.0\r\nHost: localhost\r\n\r\n",
        )
        .unwrap();
        let mut reply = String::new();
        http.read_to_string(&mut reply).unwrap();
        assert!(reply.contains("200 OK"));
        let target = if helper {
            fs::read_to_string(dir.path().join("worker")).unwrap()
        } else {
            server.0.id().to_string()
        };
        if signal == "group-term" {
            let group = rustix::process::Pid::from_raw(target.trim().parse().unwrap()).unwrap();
            rustix::process::kill_process_group(group, rustix::process::Signal::TERM).unwrap();
            let server_pid = rustix::process::Pid::from_raw(server.0.id() as i32).unwrap();
            let _ = rustix::process::kill_process(server_pid, rustix::process::Signal::TERM);
        } else {
            assert!(
                Command::new("kill")
                    .args([signal, target.trim()])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        wait_until(|| server.0.try_wait().unwrap().is_some());
        assert_eq!(server.0.wait().unwrap().success(), signal != "-KILL");
        let pid = fs::read_to_string(dir.path().join("pid")).unwrap();
        wait_until(|| {
            !Command::new("kill")
                .args(["-0", pid.trim()])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        });
    }
}
