//! Native async Rust client for the Rex server control and data APIs.

mod activity;
mod config;
mod control;
pub mod data;
mod error;
mod event_log;
mod follow;
mod pool;
pub mod text;
mod tunnel;

pub use config::{
    AmbientContext, REX_API_MAX_REVISION, REX_API_MIN_REVISION, RexClientInfo, RexConfig,
    RexEndpoint, default_socket_path, default_socket_path_for, parse_server_address,
};
pub use control::{
    CONTROL_SUBPROTOCOL, Disconnected, RexControl, RexEventMessage, RexEventView, RexWelcomeInfo,
};
pub use data::{
    DATA_SUBPROTOCOL_BYTES, DATA_SUBPROTOCOL_TERMINAL, DEFAULT_TRANSFER_STALL_TIMEOUT, DataWelcome,
    RexByteDownload, TerminalActivity, TerminalStreamParser, classify_download_close,
    classify_upload_close, decode_server_handshake, download_bytes_stream,
    encode_hello_from_ticket, encode_resume, upload_bytes_stream, upload_chunks,
};
pub use error::RexError;
pub use follow::{FollowAlignment, FollowCursor, FollowStep, fingerprint, follow_step};
pub use pool::{
    DEFAULT_MAX_FILE_BYTES, InputStep, InputTurn, OutputWait, RexClosedBlock, RexDownloadedFile,
    RexEventWait, RexFileInfo, RexFollowResult, RexHostClient, RexPasteFile, RexRuntimePool,
    RexUploadFile,
};
pub use text::{
    MarkAlignment, OutputMatch, OutputPattern, RexMarkStore, RexTerminalMark, RexTerminalText,
    TerminalLine, find_output_match, lines_since_mark,
};
pub use tunnel::{RexTunnelStream, TUNNEL_DIAL_FLAVOR, classify_tunnel_close};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    #[test]
    fn parses_unix_urls_with_spaces_and_http_addresses() {
        let ep =
            parse_server_address("unix:///Users/dp/Library/Application%20Support/rex/server.sock")
                .unwrap();
        assert_eq!(
            ep,
            RexEndpoint::Socket(PathBuf::from(
                "/Users/dp/Library/Application Support/rex/server.sock"
            ))
        );
        assert_eq!(
            parse_server_address("http://100.122.138.125:7297").unwrap(),
            RexEndpoint::Url("ws://100.122.138.125:7297".to_owned())
        );
        assert_eq!(
            parse_server_address("https://rex.example.ts.net").unwrap(),
            RexEndpoint::Url("wss://rex.example.ts.net".to_owned())
        );
        assert_eq!(
            parse_server_address("127.0.0.1:7297").unwrap(),
            RexEndpoint::Url("ws://127.0.0.1:7297".to_owned())
        );
    }

    #[test]
    fn encodes_and_decodes_binary_data_handshakes() {
        let raw_ticket = [0x42u8; 16];
        let encoded = URL_SAFE_NO_PAD.encode(raw_ticket);
        let hello = encode_hello_from_ticket(&encoded).unwrap();
        assert_eq!(hello[0], 0x01);
        assert_eq!(&hello[1..], &raw_ticket);

        let mut welcome = [0u8; 32];
        welcome[0] = 0x81;
        welcome[1..17].copy_from_slice(&[0x11u8; 16]);
        welcome[20..24].copy_from_slice(&60_000u32.to_le_bytes());
        welcome[24..32].copy_from_slice(&999u64.to_le_bytes());
        let decoded = decode_server_handshake(&welcome).unwrap();
        assert_eq!(decoded.resume_ttl_ms, 60_000);
        assert_eq!(decoded.channel_nonce, 999);

        let rej = decode_server_handshake(&[0x82, 0x02]).unwrap_err();
        assert_eq!(rej.tag(), "RexDataRejected");
    }

    #[test]
    fn apc_parser_handles_arbitrary_splits_and_spoofed_nonces() {
        let nonce = 12345u64;
        let payload = format!(
            "hello\x1b_rex1;99999;{{\"type\":\"child_exited\",\"exit_code\":99}}\x1b\\\
             world\x1b_rex1;{nonce};{{\"type\":\"child_exited\",\"exit_code\":0}}\x1b\\!"
        );
        let bytes = payload.as_bytes();
        // Only our channel's frame is hidden: the spoofed one is program output.
        let ours = format!("\x1b_rex1;{nonce};{{\"type\":\"child_exited\",\"exit_code\":0}}\x1b\\");
        let expected_out = bytes.len() - ours.len();
        // Feed it in pieces of every size, so every split point is tried.
        for size in 1..=bytes.len() {
            let mut parser = TerminalStreamParser::new(nonce);
            let mut total_out = 0;
            let mut exits = Vec::new();
            for piece in bytes.chunks(size) {
                let (out, ex) = parser.push(piece);
                total_out += out;
                exits.extend(ex);
            }
            assert_eq!(
                (total_out, exits),
                (expected_out, vec![0]),
                "pieces of {size}"
            );
        }
    }

    #[test]
    fn apc_parser_counts_lone_and_doubled_escapes_as_output() {
        let mut parser = TerminalStreamParser::new(1);
        // A lone ESC, an ESC before another ESC, and an ESC inside a foreign APC body.
        let (out, exits) = parser.push(b"a\x1bb\x1b\x1b[0m\x1b_x\x1by\x1b\\z");
        assert_eq!(exits, Vec::<i64>::new());
        // "a", ESC, "b", ESC ESC, "[0m": 8. The APC "ESC _ x" is abandoned at the next ESC: 3.
        // Then ESC "y", ESC "\\" and "z": 5.
        assert_eq!(out, 8 + 3 + 5);
    }

    #[test]
    fn apc_parser_counts_oversized_and_unterminated_sequences_as_output() {
        let nonce = 7u64;
        // A sequence with our prefix but far too long to be a message, a real one, then a
        // foreign one that never ends.
        let oversized = format!("\x1b_rex1;{nonce};{}\x1b\\", "a".repeat(70_000));
        let ours = format!("\x1b_rex1;{nonce};{{\"type\":\"child_exited\",\"exit_code\":3}}\x1b\\");
        let unterminated = format!("\x1b_G{}", "b".repeat(10_000));
        let stream = format!("x{oversized}y{ours}z{unterminated}");
        let bytes = stream.as_bytes();
        for size in (1..=64).chain([4097, 65_537, bytes.len()]) {
            let mut parser = TerminalStreamParser::new(nonce);
            let mut total_out = 0;
            let mut exits = Vec::new();
            for piece in bytes.chunks(size) {
                let (out, ex) = parser.push(piece);
                total_out += out;
                exits.extend(ex);
            }
            // Every byte but our message's is output, counted as it arrives: nothing is held
            // back waiting for a terminator that never comes.
            assert_eq!(
                (total_out, exits),
                (bytes.len() - ours.len(), vec![3]),
                "pieces of {size}"
            );
        }
    }

    #[test]
    fn an_unfinished_sequence_does_not_hide_the_exit_after_it() {
        let nonce = 7u64;
        // A program dies partway through an image sequence; then Rex reports the exit.
        let unfinished = format!("\x1b_Gf=100;{}", "c".repeat(5_000));
        let ours = format!("\x1b_rex1;{nonce};{{\"type\":\"child_exited\",\"exit_code\":9}}\x1b\\");
        let stream = format!("{unfinished}{ours}");
        let bytes = stream.as_bytes();
        for size in (1..=64).chain([bytes.len()]) {
            let mut parser = TerminalStreamParser::new(nonce);
            let mut total_out = 0;
            let mut exits = Vec::new();
            for piece in bytes.chunks(size) {
                let (out, ex) = parser.push(piece);
                total_out += out;
                exits.extend(ex);
            }
            assert_eq!(
                (total_out, exits),
                (unfinished.len(), vec![9]),
                "pieces of {size}"
            );
        }
    }

    #[test]
    fn mark_alignment_and_output_matching() {
        let before = RexTerminalText::from_tail("old pass\n$ ", 11, false);
        let mark = RexTerminalMark::from_text(&before);
        let after = RexTerminalText::from_tail("old pass\n$ cargo test\n3 passed\n", 31, false);
        let found = find_output_match(
            &after,
            &OutputPattern::Regex {
                value: r"(\d+) (passed|failed)".to_owned(),
                flags: None,
            },
            Some(&mark),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.alignment, Some(MarkAlignment::Offset));
        assert_eq!(found.line, "3 passed");
        assert_eq!(
            found.groups,
            vec![Some("3".to_owned()), Some("passed".to_owned())]
        );
    }

    #[test]
    fn a_mark_that_scrolled_out_keeps_every_later_line() {
        // A cleared screen holds only the prompt, so the mark's anchor is that one line. The
        // prompt printed after the output must not be taken for it.
        let mark = RexTerminalMark::from_text(&RexTerminalText::from_tail("\u{276f}", 100, false));
        let after =
            RexTerminalText::from_tail("29999\n30000\nTAG\n\n/tmp\n\u{276f}", 200_000, true);
        let (lines, alignment) = lines_since_mark(&after, &mark);
        assert_eq!(alignment, MarkAlignment::Unaligned);
        assert_eq!(lines.first().unwrap().text, "29999");
        let found = find_output_match(
            &after,
            &OutputPattern::Substring {
                value: "TAG".to_owned(),
            },
            Some(&mark),
            None,
        )
        .unwrap();
        assert_eq!(found.unwrap().line, "TAG");
    }

    #[test]
    fn a_trimmed_scrollback_relocates_the_mark_by_its_lines() {
        // At the mark: earlier output, then a fresh prompt.
        let mark = RexTerminalMark::from_text(&RexTerminalText::from_tail(
            "old 1\nold 2\n\n$ ",
            5_000,
            false,
        ));
        // Scrollback was trimmed (the text shrank), the command was typed onto the prompt, and
        // the run printed more output.
        let after =
            RexTerminalText::from_tail("old 1\nold 2\n\n$ make\nBUILDING\nDONE\n\n$ ", 4_900, true);
        let (lines, alignment) = lines_since_mark(&after, &mark);
        assert_eq!(alignment, MarkAlignment::Anchor);
        assert_eq!(lines.first().unwrap().text, "BUILDING");
    }

    #[test]
    fn after_a_reset_without_the_anchors_every_line_counts() {
        let mark =
            RexTerminalMark::from_text(&RexTerminalText::from_tail("a\nb\nc\n$ ", 1_000, false));
        let cleared = RexTerminalText::from_tail("fresh\n$ ", 20, false);
        let (lines, alignment) = lines_since_mark(&cleared, &mark);
        assert_eq!(alignment, MarkAlignment::Unaligned);
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn mark_store_rejects_wrong_block() {
        let store = RexMarkStore::new();
        let text = RexTerminalText::from_tail("hi\n", 3, false);
        let id = store.put("session:a", "block:1", RexTerminalMark::from_text(&text));
        assert!(store.get(&id, "session:a", "block:1").is_ok());
        let err = store.get(&id, "session:a", "block:2").unwrap_err();
        assert_eq!(err.tag(), "RexUnknownMark");
    }

    #[test]
    fn bytes_stream_close_and_chunking_rules() {
        assert!(classify_download_close("block:1", true, Some(1000), "").is_ok());
        assert_eq!(
            classify_download_close("block:1", false, Some(1000), "")
                .unwrap_err()
                .tag(),
            "RexTransferIncomplete"
        );
        assert_eq!(
            classify_download_close("block:1", false, Some(4000), "block closed")
                .unwrap_err()
                .tag(),
            "RexBlockClosed"
        );
        assert_eq!(
            classify_download_close("block:1", true, Some(1011), "read error")
                .unwrap_err()
                .tag(),
            "RexDataStreamFailed"
        );

        assert!(classify_upload_close("block:1", Some(1000), "").is_ok());
        assert_eq!(
            classify_upload_close("block:1", Some(4006), "short")
                .unwrap_err()
                .tag(),
            "RexTransferIncomplete"
        );
        assert_eq!(
            classify_upload_close("block:1", Some(4000), "")
                .unwrap_err()
                .tag(),
            "RexBlockClosed"
        );

        assert_eq!(upload_chunks(&[]).count(), 0);
        let big = vec![7u8; 140_000];
        let sizes: Vec<usize> = upload_chunks(&big).map(<[u8]>::len).collect();
        assert_eq!(sizes, vec![65_536, 65_536, 8_928]);
    }
}
