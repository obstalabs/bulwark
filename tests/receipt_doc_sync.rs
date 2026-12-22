//! Hold docs/policy-receipts.md to the declared receipt sources, in both directions.
//!
//! WO-316@v2: Rust writers cannot use an undeclared source because `Receipt` carries
//! the closed type, so no Rust code is read here. The macOS gate is Swift and writes
//! its own receipts, so `EdgeSource` lists its labels by hand, and a snapshot of the
//! lines in es_gate.swift that mention a source fails when one of them changes.

// WO-316@v2: compile the shipped declarations, not a copy of them.
#[path = "../src/receipt/source.rs"]
mod source;

use source::{EdgeSource, ReceiptSource, RecordedSource};

const DOC: &str = include_str!("../docs/policy-receipts.md");
const SWIFT: &str = include_str!("../macos-es-proof/es_gate.swift");
const LINUX: &str = "### Linux sources";
const MACOS: &str = "### macOS sources";

// WO-316@v2: the labels the Linux code declares.
fn linux_labels() -> Vec<&'static str> {
    ReceiptSource::LINUX.iter().map(|s| s.as_str()).collect()
}

// WO-316@v2: the labels declared for the macOS gate.
fn edge_labels() -> Vec<&'static str> {
    EdgeSource::ALL.iter().map(|s| s.as_str()).collect()
}

// WO-316@v2: macOS receipts come from the Swift gate and from the shared Rust writers.
fn macos_labels() -> Vec<&'static str> {
    let mut labels = edge_labels();
    labels.extend(ReceiptSource::MACOS.iter().map(|s| s.as_str()));
    labels
}

// WO-316@v2: read the first column of the one table under `heading`.
fn documented(doc: &str, heading: &str) -> Vec<String> {
    let mut lines = doc.lines().skip_while(|line| *line != heading);
    assert!(lines.next().is_some(), "missing heading {heading:?}");
    let table: Vec<&str> = lines
        .take_while(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with('|'))
        .collect();
    assert_eq!(table[0], "| Source | Meaning | Writer |", "{heading}");
    table[2..]
        .iter()
        .map(|row| {
            let cell = row.split('|').nth(1).unwrap().trim();
            let label = cell
                .strip_prefix('`')
                .and_then(|cell| cell.strip_suffix('`'))
                .unwrap_or_else(|| panic!("{heading}: source {cell:?} is not in backticks"));
            // WO-316@v2: the empty source is written as `""` so its row stays visible.
            if label == r#""""# { "" } else { label }.to_string()
        })
        .collect()
}

// WO-316@v2: name every label that is missing, stale, documented twice or declared twice.
fn drift(doc: &str, heading: &str, declared: &[&str]) -> Vec<String> {
    let rows = documented(doc, heading);
    let missing = declared
        .iter()
        .filter(|label| !rows.iter().any(|row| row == *label))
        .map(|label| format!("{heading}: {label:?} has no row"));
    let stale = rows
        .iter()
        .filter(|row| !declared.contains(&row.as_str()))
        .map(|row| format!("{heading}: {row:?} is not declared in src/receipt/source.rs"));
    let repeated = rows
        .iter()
        .enumerate()
        .filter(|(i, row)| rows[..*i].contains(row))
        .map(|(_, row)| format!("{heading}: {row:?} has more than one row"));
    let shared = declared
        .iter()
        .enumerate()
        .filter(|(i, label)| declared[..*i].contains(label))
        .map(|(_, label)| format!("{heading}: {label:?} is declared more than once"));
    missing.chain(stale).chain(repeated).chain(shared).collect()
}

// WO-316@v2: each declared source and each documented row match one to one.
#[test]
fn every_source_has_one_row_and_every_row_has_a_source() {
    let mut problems = drift(DOC, LINUX, &linux_labels());
    problems.extend(drift(DOC, MACOS, &macos_labels()));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// WO-316@v2: show that the check fails, by name, for each kind of drift and each row.
#[test]
fn drift_is_reported_with_the_label() {
    for (heading, declared) in [(LINUX, linux_labels()), (MACOS, macos_labels())] {
        let start = DOC.find(heading).unwrap();
        for label in &declared {
            let shown = if label.is_empty() { r#""""# } else { label };
            let row_start = start + DOC[start..].find(&format!("\n| `{shown}` |")).unwrap() + 1;
            let row_end = row_start + DOC[row_start..].find('\n').unwrap() + 1;

            let mut removed = DOC.to_string();
            removed.replace_range(row_start..row_end, "");
            assert_eq!(
                drift(&removed, heading, &declared),
                [format!("{heading}: {label:?} has no row")]
            );

            let mut doubled = DOC.to_string();
            doubled.insert_str(row_start, &DOC[row_start..row_end]);
            assert_eq!(
                drift(&doubled, heading, &declared),
                [format!("{heading}: {label:?} has more than one row")]
            );

            let mut twice = declared.clone();
            twice.push(label);
            assert_eq!(
                drift(DOC, heading, &twice),
                [format!("{heading}: {label:?} is declared more than once")]
            );

            let others: Vec<&str> = declared.iter().copied().filter(|l| l != label).collect();
            assert_eq!(
                drift(DOC, heading, &others),
                [format!(
                    "{heading}: {label:?} is not declared in src/receipt/source.rs"
                )]
            );
        }
    }
}

// WO-316@v2: every es_gate.swift line that contains the word "source" in any case,
// trimmed, in order, comments included. The point is to make a person look when one
// changes; nothing here understands Swift. A label set on a line without that word
// is NOT seen, for example the second line of a split conditional.
const SWIFT_SOURCE_LINES: &str = r##"
source: String,
{"ts_ms":\(nowMillis()),"host":"\(jsonEscape(hostLabel))","pid":\(pid),"dev":\(key.dev),"ino":\(key.ino),"decision":"\(decision)","source":"\(jsonEscape(source))","path":"\(jsonEscape(path))","ancestry":"\(jsonEscape(ancestry))","reason":"\(jsonEscape(reason))"}
// WO-249@v1: lift the per-source-file decision out of the AUTH_OPEN arm so the
) -> (allow: Bool, source: String, reason: String, cacheKernelAllow: Bool) {
return (allow: false, source: "edge-error",
return (allow: true, source: "outside-tree",
return (allow: true, source: "", reason: "not protected", cacheKernelAllow: true)
return (allow: true, source: "operator", reason: "operator allowed once", cacheKernelAllow: false)
return (allow: true, source: "cache", reason: "operator allowed for session", cacheKernelAllow: false)
return (allow: false, source: "static", reason: "protected inode opened by supervised tree", cacheKernelAllow: false)
return (allow: true, source: "outside-tree", reason: reason, cacheKernelAllow: false)
return (allow: true, source: "allowlist", reason: "allowlist match", cacheKernelAllow: true)
return (allow: true, source: "allowlist", reason: "directory traversal (no file content)", cacheKernelAllow: true)
return (allow: false, source: "allowlist", reason: "not in allowlist (default deny)", cacheKernelAllow: false)
source: "edge-error",
source: "edge-error",
source: d.source,
// WO-249@v1: clonefile(2) copies a source inode without opening it, so
// AUTH_OPEN never sees the read. Decide the clone's SOURCE exactly as an
let file = msg.event.clone.source
decision = (allow: false, source: config.mode == .denylist ? "static" : "allowlist",
source: decision.source,
// WO-249@v1: copyfile(3) copies without opening the source; decide the
// source as an open, and also refuse to overwrite a protected target in
let file = msg.event.copyfile.source
decision = (allow: false, source: config.mode == .denylist ? "static" : "allowlist",
decision = (allow: false, source: "static", reason: "protected inode copied by supervised tree", cacheKernelAllow: false)
source: decision.source,
let source: String
source = "outside-tree"
source = "static"
source = ""
source = "allowlist"
source = "allowlist"
source: source,
var signalSources: [DispatchSourceSignal] = []
let source = DispatchSource.makeSignalSource(signal: sig, queue: signalQueue)
source.setEventHandler {
source.resume()
signalSources.append(source)
"##;

// WO-316@v2: the labels a person read in the lines above. Update this with them.
const SWIFT_LABELS: [&str; 7] = [
    "edge-error",
    "outside-tree",
    "",
    "operator",
    "cache",
    "static",
    "allowlist",
];

const REVIEW: &str = "The source lines of macos-es-proof/es_gate.swift changed. Read them \
    for new or removed labels, update EdgeSource and the macOS table in \
    docs/policy-receipts.md, then update SWIFT_SOURCE_LINES and SWIFT_LABELS.";

// WO-316@v2: report the span between the first and the last line that differ.
fn swift_changes(swift: &str) -> Vec<String> {
    let old: Vec<&str> = SWIFT_SOURCE_LINES.trim().lines().collect();
    let new: Vec<&str> = swift
        .lines()
        .map(str::trim)
        .filter(|line| line.to_ascii_lowercase().contains("source"))
        .collect();
    let same = |(a, b): &(&&str, &&str)| a == b;
    let head = old.iter().zip(&new).take_while(same).count();
    let (old, new) = (&old[head..], &new[head..]);
    let tail = old.iter().rev().zip(new.iter().rev());
    let tail = tail.take_while(same).count();
    let removed = old[..old.len() - tail].iter().map(|l| format!("- {l}"));
    let added = new[..new.len() - tail].iter().map(|l| format!("+ {l}"));
    removed.chain(added).collect()
}

// WO-316@v2: a changed source line in the Swift gate asks for a review.
#[test]
fn swift_source_lines_are_unchanged() {
    let changes = swift_changes(SWIFT);
    assert!(changes.is_empty(), "{REVIEW}\n{}", changes.join("\n"));
}

// WO-316@v2: the declared gate labels equal the ones read from the gate.
#[test]
fn edge_sources_are_the_labels_read_in_the_swift_gate() {
    let sorted = |mut labels: Vec<&'static str>| {
        labels.sort_unstable();
        labels
    };
    assert_eq!(sorted(edge_labels()), sorted(SWIFT_LABELS.to_vec()));
}

// WO-316@v2: show the three kinds of change on text in memory; the Swift file is read-only.
#[test]
fn swift_source_line_changes_are_reported() {
    let replace = |from: &str, to: &str| {
        assert_eq!(SWIFT.matches(from).count(), 1, "{from}");
        swift_changes(&SWIFT.replace(from, to))
    };
    let once = r#"return (allow: true, source: "operator", reason: "operator allowed once", cacheKernelAllow: false)"#;
    let renamed = once.replace(r#""operator""#, r#""added""#);
    assert_eq!(
        replace(once, &renamed),
        [format!("- {once}"), format!("+ {renamed}")]
    );

    let line =
        r#"decision = (allow: false, source: config.mode == .denylist ? "static" : "allowlist","#;
    let start = "decision = (allow: false, source: config.mode == .denylist ?";
    let split = format!("{start}\n\"static\" : \"added\",");
    assert_eq!(
        swift_changes(&SWIFT.replacen(line, &split, 1)),
        [format!("- {line}"), format!("+ {start}")]
    );

    let first = "source: String,\n";
    let with_new = SWIFT.replacen(first, &format!("{first}source = \"added\"\n"), 1);
    assert_eq!(swift_changes(&with_new), [r#"+ source = "added""#]);
}

// WO-316@v2: these strings are in receipts people already have; none may change.
#[test]
fn source_strings_are_pinned() {
    assert_eq!(
        linux_labels(),
        [
            "",
            "allowlist",
            "cache",
            "channel-error",
            "fstat-fail",
            "malformed-verdict",
            "operator",
            "response-fail",
            "shutdown",
            "static",
            "timeout",
            "watch",
            "integrity",
        ]
    );
    assert_eq!(
        macos_labels(),
        [
            "",
            "allowlist",
            "cache",
            "edge-error",
            "operator",
            "outside-tree",
            "static",
            "integrity",
        ]
    );
}

// WO-316@v2: the one parse function recognizes the edge labels and keeps the rest.
#[test]
fn recorded_labels_parse_without_loss() {
    for &edge in EdgeSource::ALL {
        assert_eq!(
            RecordedSource::parse(edge.as_str().to_string()),
            RecordedSource::Edge(edge)
        );
    }
    let unknown = RecordedSource::parse("added-by-swift".to_string());
    assert_eq!(unknown, RecordedSource::Other("added-by-swift".to_string()));
    assert_eq!(unknown.as_str(), "added-by-swift");
}
