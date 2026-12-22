//! The closed set of receipt `source` values.
//!
//! WO-316@v2: a writer names a variant, never a string, so a new value cannot reach
//! a receipt without being declared here, and tests/receipt_doc_sync.rs then
//! requires a row in docs/policy-receipts.md.

// WO-316@v2: declare each writer source once, so its label, its platform gate and the
// list the document test reads cannot drift apart.
macro_rules! receipt_sources {
    (
        linux { $($linux:ident = $linux_label:literal,)+ }
        every_platform { $($shared:ident = $shared_label:literal,)+ }
    ) => {
        /// Every `source` a Rust writer can put in a decision receipt. Linux gate
        /// sources exist only in Linux builds (and tests), so on each platform a
        /// variant that no writer constructs is a dead-code error.
        // WO-316@v2: keep this enum free of dead_code allowances; that lint is the check.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ReceiptSource {
            $(#[cfg(any(target_os = "linux", test))] $linux,)+
            $($shared,)+
        }

        impl ReceiptSource {
            /// The JSON value. These strings are a stable wire format.
            // WO-316@v2: match exhaustively so every variant has exactly one label.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(#[cfg(any(target_os = "linux", test))] Self::$linux => $linux_label,)+
                    $(Self::$shared => $shared_label,)+
                }
            }

            // WO-316@v2: test-only, because a list in the product build would count as
            // a construction and silence the dead-code check.
            #[cfg(test)]
            pub const LINUX: &'static [Self] = &[$(Self::$linux,)+ $(Self::$shared,)+];

            // WO-316@v2: the sources Rust writes on macOS; the Swift gate writes the rest.
            #[cfg(test)]
            pub const MACOS: &'static [Self] = &[$(Self::$shared,)+];
        }
    };
}

receipt_sources! {
    linux {
        Unprotected = "",
        Allowlist = "allowlist",
        Cache = "cache",
        ChannelError = "channel-error",
        FstatFail = "fstat-fail",
        MalformedVerdict = "malformed-verdict",
        Operator = "operator",
        ResponseFail = "response-fail",
        Shutdown = "shutdown",
        Static = "static",
        Timeout = "timeout",
        Watch = "watch",
    }
    every_platform {
        Integrity = "integrity",
    }
}

// WO-316@v2: declare each edge label once, so the parse list cannot miss a variant.
macro_rules! edge_sources {
    ($($variant:ident = $label:literal,)+) => {
        /// The `source` values the macOS Endpoint Security gate writes itself.
        ///
        /// Those receipts never pass through a Rust writer, so this list is
        /// maintained by hand. tests/receipt_doc_sync.rs fails when a line that
        /// mentions a source changes in `macos-es-proof/es_gate.swift`, so that a
        /// person reviews it. A label missing here is still shown as written, see
        /// [`RecordedSource`].
        // WO-316@v2: name the labels Rust expects from the Swift gate in its receipts.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum EdgeSource {
            $($variant,)+
        }

        impl EdgeSource {
            // WO-316@v2: generated with the enum, so every variant is in it.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            // WO-316@v2: keep the Swift gate's labels byte for byte.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }
    };
}

edge_sources! {
    Unprotected = "",
    Allowlist = "allowlist",
    Cache = "cache",
    EdgeError = "edge-error",
    Operator = "operator",
    OutsideTree = "outside-tree",
    Static = "static",
}

/// A `source` read back from a receipts file.
// WO-316@v2: keep a label outside the edge list instead of dropping it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedSource {
    /// A label the macOS gate writes. Linux shares some of these strings; the
    /// text is the same either way.
    Edge(EdgeSource),
    /// Any other label, kept exactly as recorded.
    Other(String),
}

// WO-316@v2: read a recorded label back without losing unknown ones.
impl RecordedSource {
    /// The one place a recorded label enters Rust.
    // WO-316@v2: an unknown label stays visible to whoever reads the audit.
    pub fn parse(label: String) -> Self {
        EdgeSource::ALL
            .iter()
            .copied()
            .find(|source| source.as_str() == label)
            .map_or(Self::Other(label), Self::Edge)
    }

    // WO-316@v2: return the label exactly as it was recorded.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Edge(source) => source.as_str(),
            Self::Other(label) => label,
        }
    }
}
