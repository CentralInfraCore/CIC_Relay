//! Unit tests: the sample fixture plus the edge shapes it does not cover.

use super::{dump_all, dump_file, dump_source, FileDump, Item};

/// The sample source the unit tests dump.
const SAMPLE: &str = include_str!("../testdata/sample.rs");

/// The dump of the sample source; it must have no error.
fn sample() -> FileDump {
    let d = dump_source("sample.rs", SAMPLE);
    assert!(d.error.is_none(), "{:?}", d.error);
    d
}

/// The item of `kind` and `name` in a dump; the test panics when there is none.
fn find<'a>(d: &'a FileDump, kind: &str, name: &str) -> &'a Item {
    d.items
        .iter()
        .find(|i| i.kind == kind && i.name == name)
        .unwrap_or_else(|| panic!("no {kind} {name}"))
}

#[test]
fn file_level() {
    let d = sample();
    assert_eq!(
        d.inner_doc,
        "Sample exercises the shapes the companion generator must report."
    );
    assert_eq!(d.mods, ["child", "tests"]);
}

#[test]
fn kinds_and_order() {
    let d = sample();
    let got: Vec<(&str, &str)> = d
        .items
        .iter()
        .map(|i| (i.kind.as_str(), i.name.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("mod", "child"),
            ("const", "ALPHA"),
            ("static", "GAMMA"),
            ("trait", "Store"),
            ("struct", "Boxed"),
            ("enum", "Kind"),
            ("type", "Alias"),
            ("impl", "Boxed"),
            ("method", "new"),
            ("method", "touch"),
            ("impl", "fmt::Display for Kind"),
            ("method", "fmt"),
            ("impl", "Eq for Kind"),
            ("fn", "handle"),
            ("fn", "helper"),
            ("macro", "local_macro"),
            ("mod", "tests"),
            ("fn", "works"),
        ]
    );
}

#[test]
fn use_expansion_and_aliases() {
    let d = sample();
    let s = find(&d, "static", "GAMMA");
    assert_eq!(s.refs, ["serde_json::Value", "serde_json::Value::Null"]);
    let b = find(&d, "struct", "Boxed");
    assert_eq!(
        b.refs,
        [
            "crate::graph::Node",
            "std::collections::HashMap",
            "serde_json::Value",
            "serde::Serialize",
            "serde::Deserialize",
        ]
    );
    assert_eq!(
        b.derives.as_deref().unwrap(),
        ["Debug", "Clone", "serde::Serialize", "serde::Deserialize"]
    );
    assert_eq!(b.visibility.as_deref(), Some("pub(crate)"));
    // `use crate::graph::{self, ..}` binds `graph` itself.
    assert_eq!(find(&d, "enum", "Kind").refs, ["crate::graph::Edge"]);
}

#[test]
fn trait_shape() {
    let d = sample();
    let t = find(&d, "trait", "Store");
    assert_eq!(t.methods.as_deref().unwrap(), ["get", "len", "put"]);
    assert_eq!(
        t.supertraits.as_deref().unwrap(),
        ["std::fmt::Debug", "Send"]
    );
    assert_eq!(t.calls, ["Store::keys"]); // self in a default body
    assert_eq!(t.doc, "Store is a trait with a supertrait.");
}

#[test]
fn impls_and_methods() {
    let d = sample();
    let i = find(&d, "impl", "fmt::Display for Kind");
    assert_eq!(i.receiver.as_deref(), Some("Kind"));
    assert_eq!(i.trait_path.as_deref(), Some("std::fmt::Display"));
    let m = find(&d, "method", "fmt");
    assert_eq!(m.visibility, None); // fixed by the trait
    assert_eq!(m.trait_path.as_deref(), Some("std::fmt::Display"));
    // write!(..) arguments are read; super:: is kept for the generator.
    assert_eq!(
        m.calls,
        ["serde_json::to_string", "super::sibling::Thing::default"]
    );
    let new = find(&d, "method", "new");
    assert_eq!(new.visibility.as_deref(), Some("pub"));
    assert_eq!(new.receiver.as_deref(), Some("Boxed"));
    assert_eq!(find(&d, "method", "touch").calls, ["Boxed::size"]);
    assert_eq!(
        find(&d, "impl", "Eq for Kind").trait_path.as_deref(),
        Some("Eq")
    );
}

#[test]
fn typed_calls_only() {
    let d = sample();
    let h = find(&d, "fn", "handle");
    assert_eq!(
        h.calls,
        [
            "std::collections::HashMap::new",
            "Boxed::touch",         // let b = Boxed { .. }
            "Kind::describe",       // let c: Kind
            "reqwest::Client::get", // typed parameter
            "self::child::helper",  // declared module gets self::
            "helper",
            "make",
            "Ok",
        ]
    );
    assert!(!h.calls.iter().any(|c| c.ends_with("go"))); // untyped receiver
    assert!(h.refs.contains(&"serde_json::json".to_string())); // macro path
}

#[test]
fn test_marking() {
    let d = sample();
    assert!(find(&d, "mod", "tests").test);
    let w = find(&d, "fn", "works");
    assert!(w.test);
    assert_eq!(w.mod_path, ["tests"]);
    assert!(!find(&d, "fn", "helper").test);
}

#[test]
fn macro_visibility() {
    let src =
        "#[macro_export]\nmacro_rules! m { () => {} }\nlazy_static! { static ref X: u8 = 1; }\n";
    let d = dump_source("m.rs", src);
    assert_eq!(d.items.len(), 1); // unnamed invocation is not an item
    assert_eq!(d.items[0].visibility.as_deref(), Some("pub"));
}

#[test]
fn misc_items() {
    let src = r#"
#![cfg(test)]
extern crate alloc as heap;
extern crate _x as _;
use other::{Thing as Renamed, Gone as _, glob::*};
use other::sub::{self as s2};
/// U.
pub(super) union U { a: u32, b: heap::boxed::Box<u8> }
pub(in crate::x) type T = Renamed;
extern "C" { pub fn ext(p: *const u8) -> s2::Out; }
impl<'a> Tr for &'a (u8, u16) { fn f(&self) { (self).g(); } }
impl !Send for U {}
#[cfg(test)]
impl U { #[tokio::test] async fn t(x: &Renamed) { x.h(); } }
fn q() { let (a, b) = (1, 2); <u8 as From<u8>>::from(1); let z: [u8; 1]; }
"#;
    let d = dump_source("x.rs", src);
    assert!(d.error.is_none(), "{:?}", d.error);
    assert!(d.items.iter().all(|i| i.test)); // #![cfg(test)] on the file
    let u = find(&d, "union", "U");
    assert_eq!(u.visibility.as_deref(), Some("pub(super)"));
    assert_eq!(u.refs, ["alloc::boxed::Box"]);
    assert_eq!(u.doc, "U.");
    let t = find(&d, "type", "T");
    assert_eq!(t.visibility.as_deref(), Some("pub(in crate::x)"));
    assert_eq!(t.refs, ["other::Thing"]);
    assert_eq!(find(&d, "fn", "ext").refs, ["other::sub::Out"]);
    let i = find(&d, "impl", "Tr for (u8,u16)");
    assert_eq!(i.receiver.as_deref(), Some("(u8,u16)"));
    assert_eq!(find(&d, "method", "f").calls, ["(u8,u16)::g"]);
    assert_eq!(
        find(&d, "impl", "!Send for U").trait_path.as_deref(),
        Some("Send")
    );
    assert_eq!(find(&d, "method", "t").calls, ["other::Thing::h"]);
    assert_eq!(find(&d, "fn", "q").calls, Vec::<String>::new());
}

#[test]
fn parse_error_has_position() {
    let d = dump_source("bad.rs", "fn x( {");
    let e = d.error.unwrap();
    assert!(e.starts_with("bad.rs:1:"), "{e}");
    assert!(d.items.is_empty());
}

#[test]
fn read_error_and_dump_all() {
    let out = dump_all(["/nonexistent/x.rs"]);
    assert_eq!(out.files.len(), 1);
    assert!(out.files[0]
        .error
        .as_deref()
        .unwrap()
        .contains("/nonexistent/x.rs"));
    let ok = dump_file(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/sample.rs"));
    assert!(ok.error.is_none());
    let json = serde_json::to_value(&ok).unwrap();
    assert!(json.get("error").is_none());
    assert_eq!(json["items"][10]["trait"], "std::fmt::Display");
}

/// A one-segment path that names a declared module stays as it is; only a longer path gets `self::`.
#[test]
fn single_segment_module_name_is_not_prefixed() {
    let d = dump_source("m.rs", "mod m {}\nfn q() { m(); m::go(); }\n");
    assert!(d.error.is_none(), "{:?}", d.error);
    assert_eq!(find(&d, "fn", "q").calls, ["m", "self::m::go"]);
}

/// A parenthesized type and a parenthesized reference both carry the type of the receiver.
#[test]
fn receiver_types_through_parens_and_references() {
    let src = "fn q(x: (Foo), y: (&Bar)) { x.a(); (&x).b(); y.c(); }\n";
    let d = dump_source("p.rs", src);
    assert!(d.error.is_none(), "{:?}", d.error);
    assert_eq!(find(&d, "fn", "q").calls, ["Foo::a", "Foo::b", "Bar::c"]);
}

/// A qualified path (`<T as Trait>::Out`) is not a plain type name, so a call on it is untyped.
#[test]
fn qualified_path_types_are_not_plain() {
    let src = "fn q(x: <T as Tr>::Out) { x.go(); }\nfn r() { let x: Foo = f(); (<u8>::x).go(); }\n";
    let d = dump_source("q.rs", src);
    assert!(d.error.is_none(), "{:?}", d.error);
    assert!(!find(&d, "fn", "q").calls.iter().any(|c| c.ends_with("go")));
    assert!(!find(&d, "fn", "r").calls.iter().any(|c| c.ends_with("go")));
}

/// A type in a none-delimited group (it comes from a macro) is read through, as a parenthesized one is.
#[test]
fn grouped_type_is_read_through() {
    let ty = syn::Type::Group(syn::TypeGroup {
        group_token: syn::token::Group::default(),
        elem: Box::new(syn::parse_str::<syn::Type>("Foo").unwrap()),
    });
    let ctx = super::Ctx {
        scopes: &[],
        self_ty: None,
    };
    assert_eq!(ctx.type_name(&ty).as_deref(), Some("Foo"));
    assert_eq!(super::type_short(&ty), "Foo");
}

/// An outer doc comment is not the inner one of the same module, and the inner one is not the outer.
#[test]
fn outer_and_inner_docs_are_kept_apart() {
    let src = "/// outer\n#[derive(Debug)]\nmod m {\n    //! inner\n}\n";
    let d = dump_source("d.rs", src);
    assert!(d.error.is_none(), "{:?}", d.error);
    assert_eq!(find(&d, "mod", "m").doc, "outer");
}

/// The receiver of an impl for a qualified path is written as it is, not read as a plain path.
#[test]
fn impl_for_a_qualified_path_keeps_its_text() {
    let d = dump_source("i.rs", "impl Tr for <T as Bar>::Out {}\n");
    assert!(d.error.is_none(), "{:?}", d.error);
    let i = d.items.iter().find(|i| i.kind == "impl").unwrap();
    assert_eq!(i.receiver.as_deref(), Some("<TasBar>::Out"));
}

/// The constants and types of an impl are read for what they mention.
#[test]
fn impl_consts_and_types_are_read() {
    let src = "impl Tr for X { const A: a::One = 1; type Out = b::Two; }\n";
    let d = dump_source("c.rs", src);
    assert!(d.error.is_none(), "{:?}", d.error);
    let i = d.items.iter().find(|i| i.kind == "impl").unwrap();
    assert_eq!(i.refs, ["a::One", "b::Two"]);
}

/// The file name is reported on success, on a parse error and on a read error.
#[test]
fn the_file_name_is_always_reported() {
    assert_eq!(dump_source("ok.rs", "fn f() {}").file, "ok.rs");
    assert_eq!(dump_source("bad.rs", "fn x( {").file, "bad.rs");
    assert_eq!(dump_file("/nonexistent/y.rs").file, "/nonexistent/y.rs");
}
