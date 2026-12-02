//! Throughput checks, ignored by default. Run in release mode:
//! `cargo test --release -p rex-client --test speed -- --ignored --nocapture`

use std::time::{Duration, Instant};

use rex_client::TerminalStreamParser;

const NONCE: u64 = 0x5eed;

/// Median time of `runs` runs of `f`.
fn median(runs: usize, mut f: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed()
        })
        .collect();
    times.sort();
    times[runs / 2]
}

fn parse(stream: &[u8], chunk: usize) -> usize {
    let mut parser = TerminalStreamParser::new(NONCE);
    let mut out = 0;
    for piece in stream.chunks(chunk) {
        out += parser.push(piece).0;
    }
    out
}

fn report(name: &str, stream: &[u8]) {
    let expected = parse(stream, 64 * 1024);
    let time = median(7, || {
        assert_eq!(std::hint::black_box(parse(stream, 64 * 1024)), expected);
    });
    let mib = stream.len() as f64 / (1024.0 * 1024.0);
    println!(
        "{name:<28} {mib:>5.0} MiB  {:>8.2} ms  {:>8.0} MiB/s",
        time.as_secs_f64() * 1e3,
        mib / time.as_secs_f64()
    );
}

/// Builds about `size` bytes by repeating `unit`.
fn repeat(unit: &[u8], size: usize) -> Vec<u8> {
    unit.iter().copied().cycle().take(size).collect()
}

#[test]
#[ignore = "speed check; run in release mode"]
fn terminal_parser_throughput() {
    let size = 64 * 1024 * 1024;
    // Build output: plain lines.
    report(
        "plain text",
        &repeat(b"   Compiling rex-client v0.1.0 (/home/dp/code)\n", size),
    );
    // A TUI redrawing: colours and cursor moves every few bytes.
    report(
        "colourful TUI",
        &repeat(
            b"\x1b[38;5;208m\xe2\x94\x82\x1b[0m item \x1b[1;31mred\x1b[0m\x1b[2K\r",
            size,
        ),
    );
    // Images: kitty graphics APC sequences with 4 KiB payloads.
    let mut image = b"\x1b_Gf=100,m=1;".to_vec();
    image.extend(repeat(b"iVBORw0KGgoAAAANSUhEUgAA", 4096));
    image.extend_from_slice(b"\x1b\\");
    report("image sequences", &repeat(&image, size));
    // Rex's own exit frames between short lines.
    let mut frames = format!(
        "line of output\n\x1b_rex1;{NONCE};{{\"type\":\"child_exited\",\"exit_code\":0}}\x1b\\"
    )
    .into_bytes();
    frames.extend_from_slice(b"more\n");
    report("our frames", &repeat(&frames, size / 4));
}
