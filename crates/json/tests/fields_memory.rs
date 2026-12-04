//! B15: `parse_fields` validates an unread value without copying it,
//! measured as a child process's peak resident set size.
#![forbid(unsafe_code)]

/// The unread value's length: 64 MiB, far above the harness's own few MiB.
const PAD: u64 = 64 << 20;

/// Selects the child's document and parse, and makes the child test do its work.
const MODE: &str = "JSON_FIELDS_MEMORY_MODE";

/// `open`, then [`PAD`] copies of `fill`, then `close`, built in place so the
/// child holds one copy of the input.
fn document(open: &[u8], fill: u8, close: &[u8]) -> Vec<u8> {
    let pad = usize::try_from(PAD).unwrap();
    let mut document = Vec::with_capacity(open.len() + pad + close.len());
    document.extend_from_slice(open);
    document.resize(open.len() + pad, fill);
    document.extend_from_slice(close);
    document
}

/// Does nothing unless [`MODE`] is set; the parent runs it in a child process.
#[test]
fn memory_child() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    let (open, fill, close): (&[u8], u8, &[u8]) = match mode.as_str() {
        "parse" | "string" => (br#"{"stem":"s","pad":""#, b'x', br#""}"#),
        "nested" => (br#"{"o":[0,{"pad":""#, b'x', br#""}],"stem":"s"}"#),
        "number" => (br#"{"stem":"s","n":"#, b'1', b"}"),
        "root" => (b"\"", b'x', b"\""),
        other => panic!("unknown {MODE} {other}"),
    };
    let document = document(open, fill, close);
    if mode == "parse" {
        let value = json::parse(&document).unwrap();
        assert_eq!(value.field("stem").unwrap().as_str(), Ok("s"));
        let pad = value.field("pad").unwrap().as_str().unwrap();
        assert_eq!(u64::try_from(pad.len()), Ok(PAD));
    } else if mode == "root" {
        assert_eq!(json::parse_fields(&document, &["stem"]), Ok(None));
    } else {
        let fields = json::parse_fields(&document, &["stem"]).unwrap().unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields["stem"].as_str(), Ok("s"));
    }
    // Linux: the parent reads the peak from this line, taken while the
    // document is still held.
    #[cfg(target_os = "linux")]
    println!("{}", vm_hwm_line());
}

/// This process's `VmHWM:` line from `/proc/self/status`, its peak resident set
/// in kB (1024 bytes: on the aws-perf host a process's `VmRSS` kB times 1024
/// equals its `statm` resident pages times the 4096-byte page).
#[cfg(target_os = "linux")]
fn vm_hwm_line() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("VmHWM in /proc/self/status")
        .to_owned()
}

/// The child's peak RSS in bytes, from `/usr/bin/time -l` as httpc's B70 reads it.
#[cfg(target_os = "macos")]
fn peak_rss(mode: &str) -> u64 {
    let output = std::process::Command::new("/usr/bin/time")
        .arg("-l")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "memory_child", "--nocapture"])
        .env_clear()
        .env(MODE, mode)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{mode}: {stdout}{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "{mode}: {stdout}"
    );
    stderr
        .lines()
        .find_map(|line| {
            line.strip_suffix(" maximum resident set size")
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
        .expect("time -l maximum resident set size in bytes")
}

/// The child's peak RSS in bytes, from the `VmHWM` line the child prints from
/// its own `/proc/self/status` after its parse (proc(5): a high-water mark kept
/// with the kernel's scalability approximation, far inside the margins below).
#[cfg(target_os = "linux")]
fn peak_rss(mode: &str) -> u64 {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "memory_child", "--nocapture"])
        .env_clear()
        .env(MODE, mode)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{mode}: {stdout}{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "{mode}: {stdout}"
    );
    // Run single-threaded, libtest writes `test memory_child ... ` before the
    // test body's output on the same line, so the value is found mid-line.
    let kb = stdout
        .lines()
        .find_map(|line| {
            line.split_once("VmHWM:")
                .and_then(|(_, value)| value.trim().strip_suffix(" kB"))
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
        .unwrap_or_else(|| panic!("{mode}: no VmHWM line in kB in {stdout}"));
    kb * 1024
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn b15_an_unread_value_is_validated_without_a_copy() {
    // Control: the tree parser holds the input and its decoded copy of the pad
    // (measured 135,471,104 bytes on macOS, 135,389,184 on Linux); 96 MiB keeps
    // it apart from the 80 MiB ceiling below without resting on the harness's
    // ~1.2 MiB baseline.
    let tree = peak_rss("parse");
    eprintln!("64 MiB unread value: parse peak RSS {tree} bytes");
    assert!(
        tree > PAD + PAD / 2,
        "parse peak RSS {tree} shows no copy of the pad"
    );
    // The projection holds the input alone, plus the harness's few MiB.
    for mode in ["string", "nested", "number", "root"] {
        let fields = peak_rss(mode);
        eprintln!("64 MiB unread value: parse_fields ({mode}) peak RSS {fields} bytes");
        assert!(
            fields < PAD + PAD / 4,
            "parse_fields ({mode}) peak RSS {fields} copies the pad"
        );
    }
}
