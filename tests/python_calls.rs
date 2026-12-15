// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Python call-receiver typing. Each test files its edges through the
// extractor: a receiver the file proves becomes a tagged edge against
// its owner, while an unproven one keeps its dispatch row and tags
// nothing. The module is `test`, so same-file classes spell `test.C.
use std::path::Path;

use semcode::{CallEdge, TreeSitterAnalyzer};

fn functions_of_py(source: &str) -> Vec<(String, Vec<CallEdge>)> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("test.py"), "testhash", None)
        .unwrap()
        .functions
        .into_iter()
        .map(|f| (f.name, f.calls.unwrap_or_default()))
        .collect()
}

fn tagged(calls: &[CallEdge], member: &str) -> Vec<String> {
    let mut owners: Vec<String> = calls
        .iter()
        .filter_map(|edge| match edge {
            CallEdge::Tagged { call, owner } if call == member => Some(owner.clone()),
            _ => None,
        })
        .collect();
    owners.sort();
    owners
}

fn has_plain(calls: &[CallEdge], name: &str) -> bool {
    calls
        .iter()
        .any(|edge| matches!(edge, CallEdge::Plain(callee) if callee == name))
}

fn calls_of<'a>(functions: &'a [(String, Vec<CallEdge>)], caller: &str) -> &'a [CallEdge] {
    functions
        .iter()
        .find(|(name, _)| name == caller)
        .map(|(_, calls)| calls.as_slice())
        .unwrap()
}

/// `self.m()` already tagged before receiver typing: the pin holds the
/// floor — typing may add owners beside it, never move it.
#[test]
fn self_call_stays_enclosing_owner_tagged() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   def touch(self):\n\
         \x20       self.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["test.Box".to_string()]
    );
}

/// An annotated parameter tags against the annotation as written: the
/// lookup matches the spelling against stored qualifiers later.
#[test]
fn annotated_parameter_tags_as_written() {
    let functions = functions_of_py("def f(x: Foo):\n    x.m()\n");
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["Foo".to_string()]
    );
}

/// A dotted annotation tags with its full path, still as written.
#[test]
fn dotted_annotation_tags_full_path() {
    let functions = functions_of_py("def f(x: mod.Foo):\n    x.m()\n");
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["mod.Foo".to_string()]
    );
}

/// `cls.m()` tags against the enclosing class, whatever the first
/// parameter's spelling.
#[test]
fn classmethod_first_parameter_names_class() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   @classmethod\n\
         \x20   def make(cls):\n\
         \x20       cls.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "make"), "m"),
        vec!["test.Box".to_string()]
    );
}

/// A staticmethod's first parameter is ordinary: unannotated it tags
/// nothing, annotated it tags the annotation.
#[test]
fn staticmethod_first_parameter_is_ordinary() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   @staticmethod\n\
         \x20   def m(x, y: Foo):\n\
         \x20       x.a()\n\
         \x20       y.b()\n",
    );
    let calls = calls_of(&functions, "m");
    assert!(tagged(calls, "a").is_empty());
    assert_eq!(tagged(calls, "b"), vec!["Foo".to_string()]);
}

/// What `__init__` builds through the instance, a later method reads:
/// `self.h.m()` tags against the constructed class as written — the
/// lookup matches the spelling against stored qualifiers later.
#[test]
fn constructor_attribute_tags_qualified() {
    let functions = functions_of_py(
        "class Helper:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = Helper()\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["test.Helper".to_string()]
    );
}

/// A bare annotation assigns nothing: the instance never gains the
/// attribute, so reads through it prove nothing. An annotation only
/// governs a value the body actually writes.
#[test]
fn class_body_annotation_proves_attribute() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   h: Helper\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n\
         class Helper:\n\
         \x20   def m(self):\n\
         \x20       pass\n",
    );
    assert!(tagged(calls_of(&functions, "touch"), "m").is_empty());
}

/// Another method's write poisons the constructor's proof: the read
/// after it may find anything.
#[test]
fn rebound_attribute_tags_nothing() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = Helper()\n\
         \x20   def reset(self):\n\
         \x20       self.h = something()\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "touch"), "m").is_empty());
}

/// A class name shadowed by a parameter is a factory call, not a
/// construction: the shadowing binding wins over the class table, so
/// the result proves nothing.
#[test]
fn shadowed_class_name_proves_nothing() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   pass\n\
         def f(Foo):\n\
         \x20   x = Foo()\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A shadowing write earlier in the same function blinds the later
/// read: the local holds the factory's unknown, not the class.
#[test]
fn shadowed_local_name_proves_nothing() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   pass\n\
         def f():\n\
         \x20   Foo = make()\n\
         \x20   x = Foo()\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A copy of a live annotation copies the type: aliasing a proven
/// name proves the alias too.
#[test]
fn copy_keeps_annotation() {
    let functions = functions_of_py("def f(x: Foo):\n    y = x\n    y.m()\n");
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["Foo".to_string()]
    );
}

/// A copy of a rebound name copies the rebound, not the annotation:
/// the timeline's latest write wins over the declaration.
#[test]
fn copy_after_rebound_proves_nothing() {
    let functions = functions_of_py(
        "def f(x: Foo):\n\
         \x20   x = make()\n\
         \x20   y = x\n\
         \x20   y.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A constructor parameter shadowing a class blinds the attribute
/// it builds: the instance holds the argument, not a construction.
#[test]
fn ctor_param_shadow_blinds_attribute() {
    let functions = functions_of_py(
        "class Widget:\n\
         \x20   def process(self):\n\
         \x20       return 1\n\
         class Maker:\n\
         \x20   def __init__(self, Widget):\n\
         \x20       self.made = Widget()\n\
         \x20   def run(self):\n\
         \x20       return self.made.process()\n",
    );
    assert!(tagged(calls_of(&functions, "run"), "process").is_empty());
}

/// A constructor local shadowing a class blinds the attribute it
/// builds: the class pass reads the overlay's finished timeline.
#[test]
fn ctor_local_shadow_blinds_attribute() {
    let functions = functions_of_py(
        "class Widget:\n\
         \x20   def process(self):\n\
         \x20       return 1\n\
         class Maker:\n\
         \x20   def __init__(self):\n\
         \x20       Widget = make()\n\
         \x20       self.made = Widget()\n\
         \x20   def run(self):\n\
         \x20       return self.made.process()\n",
    );
    assert!(tagged(calls_of(&functions, "run"), "process").is_empty());
}

/// A shadowed head builds no initializer edge: the call is a
/// factory call, so the bare name stands alone.
#[test]
fn shadowed_head_skips_init_edge() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   pass\n\
         def f(Foo):\n\
         \x20   x = Foo()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "Foo"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A call through a shadowed class name tags nothing: the name
/// reads as its binding, not the class table.
#[test]
fn shadowed_class_call_through_tags_nothing() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(Foo):\n\
         \x20   Foo.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A shadowed dotted base tags nothing: the base reads as its
/// binding, so the attribute path never starts.
#[test]
fn shadowed_dotted_base_tags_nothing() {
    let functions = functions_of_py(
        "class Widget:\n\
         \x20   def process(self):\n\
         \x20       pass\n\
         class Helper:\n\
         \x20   def __init__(self):\n\
         \x20       self.x = Widget()\n\
         def f(Helper):\n\
         \x20   Helper.x.process()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "process").is_empty());
}

/// Two same-named classes in different functions stay apart: each
/// construction tags its own qualified owner.
#[test]
fn same_named_local_classes_stay_apart() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   class C:\n\
         \x20       pass\n\
         \x20   return C()\n\
         def g():\n\
         \x20   class C:\n\
         \x20       pass\n\
         \x20   return C()\n",
    );
    let f_calls = calls_of(&functions, "f");
    let g_calls = calls_of(&functions, "g");
    assert!(has_plain(f_calls, "C"));
    assert!(has_plain(g_calls, "C"));
    let f_init = tagged(f_calls, "__init__");
    let g_init = tagged(g_calls, "__init__");
    assert_eq!(f_init.len(), 1);
    assert_eq!(g_init.len(), 1);
    assert_ne!(f_init, g_init);
}

/// A method cannot see its class's nested names: the call keeps its
/// bare edge and gains no initializer.
#[test]
fn method_call_to_nested_class_name_proves_nothing() {
    let functions = functions_of_py(
        "class Outer:\n\
         \x20   class Helper:\n\
         \x20       pass\n\
         \x20   def m(self):\n\
         \x20       return Helper()\n",
    );
    let calls = calls_of(&functions, "m");
    assert!(has_plain(calls, "Helper"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A default before its nested definition misses, one after hits:
/// defaults evaluate where the method is defined, in order.
#[test]
fn class_body_read_orders_against_nested_definition() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20   def early(self, x=B()):\n\
         \x20       return x\n\
         \x20   class B:\n\
         \x20       pass\n\
         \x20   def late(self, x=B()):\n\
         \x20       return x\n",
    );
    let early = calls_of(&functions, "early");
    assert!(has_plain(early, "B"));
    assert!(tagged(early, "__init__").is_empty());
    let late = calls_of(&functions, "late");
    assert!(has_plain(late, "B"));
    assert_eq!(tagged(late, "__init__"), vec!["test.Alias.B".to_string()]);
}

/// A default value evaluates in the enclosing class scope: the
/// nested class resolves qualified.
#[test]
fn default_value_sees_enclosing_class_scope() {
    let functions = functions_of_py(
        "class Finder:\n\
         \x20   class Context:\n\
         \x20       pass\n\
         \x20   def find(self, context=Context()):\n\
         \x20       return context\n",
    );
    let calls = calls_of(&functions, "find");
    assert!(has_plain(calls, "Context"));
    assert_eq!(
        tagged(calls, "__init__"),
        vec!["test.Finder.Context".to_string()]
    );
}

/// if/else alternative definitions share one path: either branch
/// builds the same qualified owner.
#[test]
fn alternative_definitions_share_one_path() {
    let functions = functions_of_py(
        "if cond:\n\
         \x20   class C:\n\
         \x20       pass\n\
         else:\n\
         \x20   class C:\n\
         \x20       pass\n\
         def f():\n\
         \x20   return C()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "C"));
    assert_eq!(tagged(calls, "__init__"), vec!["test.C".to_string()]);
}

/// A rebinding kills the class proof even where the class is
/// defined: `K = wrap(K)` leaves a factory, not a construction.
#[test]
fn rebound_class_name_proves_nothing() {
    let functions = functions_of_py(
        "class K:\n\
         \x20   pass\n\
         def f():\n\
         \x20   K = wrap(K)\n\
         \x20   x = K()\n\
         \x20   x.m()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "K"));
    assert!(tagged(calls, "__init__").is_empty());
    assert!(tagged(calls, "m").is_empty());
}

/// A call through the class names the class: `C.m()` tags qualified.
#[test]
fn call_through_class_tags_qualified() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   Box.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Box".to_string()]
    );
}

/// A construction keeps its bare edge and gains the initializer: `C()`
/// still names `C`, beside `test.C::__init__`.
#[test]
fn construction_gains_init_edge() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   def __init__(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   Box()\n\
         \x20   Unknown()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "Box"));
    assert!(has_plain(calls, "Unknown"));
    assert_eq!(tagged(calls, "__init__"), vec!["test.Box".to_string()]);
}

/// An unannotated parameter proves nothing: no tag, whatever the name.
#[test]
fn unannotated_receiver_tags_nothing() {
    let functions = functions_of_py("def f(x):\n    x.m()\n");
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A rebound name proves nothing: the annotation's type lost to a call
/// whose value the file never states.
#[test]
fn rebound_parameter_tags_nothing() {
    let functions = functions_of_py("def f(x: Foo):\n    x = make()\n    x.m()\n");
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `global` write of a second class unproves the module binding:
/// the construction at module level no longer types the read.
#[test]
fn global_write_with_provable_binding_unproves() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Bar:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x = Foo()\n\
         def use():\n\
         \x20   x.m()\n\
         def reset():\n\
         \x20   global x\n\
         \x20   x = Bar()\n",
    );
    assert!(tagged(calls_of(&functions, "use"), "m").is_empty());
}

/// A module binding without interference types its readers: the
/// construction proves through a class the file defines.
#[test]
fn clean_module_binding_types_readers() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x = Foo()\n\
         def use():\n\
         \x20   x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "use"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// A loop rebinding kills an earlier proof: the head event owns
/// every rebinding in the body, so a read after the loop proves
/// nothing even where the annotation still names the class.
#[test]
fn loop_rebinding_kills_earlier_proof() {
    let functions = functions_of_py(
        "class Widget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   def __init__(self, w: Widget):\n\
         \x20       w = Widget()\n\
         \x20       for i in items:\n\
         \x20           w = wrap(w)\n\
         \x20       self.made = w\n\
         \x20   def touch(self):\n\
         \x20       self.made.m()\n",
    );
    assert!(tagged(calls_of(&functions, "touch"), "m").is_empty());
}

/// A constructor copies a module-proven name the same way a reader
/// does: the class pass falls back to the finished module bindings.
#[test]
fn constructor_copies_module_binding() {
    let functions = functions_of_py(
        "class Widget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         W = Widget()\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.made = W\n\
         \x20   def touch(self):\n\
         \x20       self.made.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["test.Widget".to_string()]
    );
}

/// A nested function reads what it captures: the enclosing parameter
/// types the receiver inside.
#[test]
fn nested_function_reads_captured_binding() {
    let functions = functions_of_py(
        "def outer(x: Foo):\n\
         \x20   def inner():\n\
         \x20       x.m()\n",
    );
    let inner = functions
        .iter()
        .find(|(name, _)| name == "inner")
        .map(|(_, calls)| calls.as_slice())
        .unwrap();
    assert_eq!(tagged(inner, "m"), vec!["Foo".to_string()]);
}

/// `Any` and friends prove nothing, quoted or not: the synonym stays
/// unknown exactly like an absent annotation.
#[test]
fn synonym_annotations_tag_nothing() {
    let functions =
        functions_of_py("def f(a: Any, b: \"Any\", c: object):\n    a.m()\n    b.n()\n    c.o()\n");
    let calls = calls_of(&functions, "f");
    assert!(tagged(calls, "m").is_empty());
    assert!(tagged(calls, "n").is_empty());
    assert!(tagged(calls, "o").is_empty());
}

/// A loop variable rebinds: the annotation's type does not survive
/// `for x in ...`.
#[test]
fn for_target_poisons_binding() {
    let functions = functions_of_py(
        "def f(x: Foo, items):\n    x.m()\n    for x in items:\n        pass\n    x.n()\n",
    );
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// `with ... as` rebinds: the name after `as` proves nothing.
#[test]
fn with_alias_poisons_binding() {
    let functions = functions_of_py(
        "def f(x: Foo):\n    x.m()\n    with open(p) as x:\n        pass\n    x.n()\n",
    );
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// `except ... as` rebinds its name the same way.
#[test]
fn except_alias_poisons_binding() {
    let functions = functions_of_py(
        "def f(x: Foo):\n    x.m()\n    try:\n        pass\n    except E as x:\n        pass\n    x.n()\n",
    );
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A walrus binds its target: later reads cannot trust the earlier type.
#[test]
fn walrus_poisons_binding() {
    let functions = functions_of_py("def f(x: Foo):\n    x.m()\n    (x := make())\n    x.n()\n");
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A match capture binds: `case Single(x)` rebinds `x`.
#[test]
fn match_capture_poisons_binding() {
    let functions = functions_of_py(
        "def f(x: Foo, subj):\n    x.m()\n    match subj:\n        case [x]:\n            pass\n    x.n()\n",
    );
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A class head in a case pattern is a reference, not a capture: the
/// class binding survives the match.
#[test]
fn match_class_head_is_not_a_capture() {
    let functions = functions_of_py(
        "def f(x: Foo, subj):\n    match subj:\n        case Foo():\n            pass\n    x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["Foo".to_string()]
    );
}

/// `del` unbinds: reads after it prove nothing.
#[test]
fn del_poisons_binding() {
    let functions = functions_of_py("def f(x: Foo):\n    x.m()\n    del x\n    x.n()\n");
    // The second read is dead code at runtime, but the map must not
    // claim it still knows the type: poison, not a stale tag.
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// `del self.x` unproves the attribute: the constructor's proof dies
/// with the attribute.
#[test]
fn del_self_attr_poisons_attribute() {
    let functions = functions_of_py(
        "class Helper:\n\
         \x20   pass\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = Helper()\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n\
         \x20       del self.h\n\
         \x20       self.h.n()\n",
    );
    let calls = calls_of(&functions, "touch");
    assert_eq!(tagged(calls, "m"), vec!["test.Helper".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// An import rebinds its names: a parameter shadowed by an import
/// proves nothing after it.
#[test]
fn import_poisons_binding() {
    let functions = functions_of_py("def f(x: Foo):\n    x.m()\n    import x\n    x.n()\n");
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A star import rebinds everything: every binding turns uncertain.
#[test]
fn star_import_poisons_everything() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   pass\n\
         y = Foo()\n\
         def f(x: Bar):\n\
         \x20   y.m()\n\
         \x20   from mod import *\n\
         \x20   y.n()\n",
    );
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["test.Foo".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A module-level star import poisons the module map too: a member
/// call on an otherwise-known module files untyped, since the star
/// may have rebound the module name itself.
#[test]
fn module_star_import_untypes_member_calls() {
    let (_, dispatch, _) = sites_of_py("import json\nfrom m import *\njson.loads(x)\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "loads", "{dispatch:?}");
    assert_eq!(dispatch[0].receiver_type.as_deref(), None, "{dispatch:?}");
}

/// A `nonlocal` write rebinds whatever scope holds the name, and no
/// span says which reads run after it: the name stays unknown in
/// every scope until that scope binds it again itself.
#[test]
fn nonlocal_write_poisons_enclosing() {
    let functions = functions_of_py(
        "def outer(x: Foo):\n\
         \x20   x.m()\n\
         \x20   def inner():\n\
         \x20       nonlocal x\n\
         \x20       x = make()\n\
         \x20   x.n()\n",
    );
    let outer = calls_of(&functions, "outer");
    assert!(tagged(outer, "m").is_empty());
    assert!(tagged(outer, "n").is_empty());
}

/// A conditional typed rebinding unproves what follows: the `if`
/// arm may hold another class, so the later read proves nothing.
#[test]
fn conditional_typed_rebinding_unproves() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Bar:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(c):\n\
         \x20   x = Foo()\n\
         \x20   if c:\n\
         \x20       x = Bar()\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A conditional typed rebinding at module level unproves every
/// reader: the module poison, not the stamp event, kills it.
#[test]
fn module_conditional_typed_rebinding_unproves() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Bar:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x = Foo()\n\
         if cond:\n\
         \x20   x = Bar()\n\
         def g():\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A clean binding still types: the control for the poison tests.
#[test]
fn control_clean_binding_types() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   x = Foo()\n\
         \x20   x.m()\n",
    );
    assert_eq!(tagged(calls_of(&functions, "f"), "m").len(), 1);
}

/// A read inside a loop body before a textual rebinding still loses:
/// the second iteration reads the rebound value.
#[test]
fn loop_back_read_stays_untyped() {
    let functions = functions_of_py(
        "def f(x: Foo, items):\n    for y in items:\n        x.m()\n        x = make()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A read before the loop keeps the outer value: the loop has not run
/// yet, whatever it rebinds later.
#[test]
fn pre_loop_read_keeps_outer_value() {
    let functions =
        functions_of_py("def f(x: Foo, items):\n    x.m()\n    for x in items:\n        pass\n");
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["Foo".to_string()]
    );
}

/// Names collect before bodies read them: a constructor proves through
/// a class defined later in the file, not just earlier ones.
#[test]
fn later_defined_class_still_proves() {
    let functions = functions_of_py(
        "class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = Helper()\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n\
         class Helper:\n\
         \x20   def m(self):\n\
         \x20       pass\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["test.Helper".to_string()]
    );
}

/// A `finally` guarantee covers only its own `try`: a write under a
/// nested `finally` stays conditional where an outer `try` may fail
/// first.
#[test]
fn nested_finally_stays_conditional() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   h = Gadget()\n\
         \x20   def __init__(self):\n\
         \x20       try:\n\
         \x20           try:\n\
         \x20               pass\n\
         \x20           finally:\n\
         \x20               self.h = C()\n\
         \x20       except:\n\
         \x20           pass\n\
         def f(b: Box):\n\
         \x20   b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A destructuring target proves nothing about any name it binds:
/// each element may hold anything.
#[test]
fn module_destructure_poisons() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x = C()\n\
         x, = (Gadget(),)\n\
         def f():\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A constructor branch that may not run proves nothing: the other
/// branch keeps whatever the attribute held before.
#[test]
fn conditional_ctor_write_proves_nothing() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   h = Gadget()\n\
         \x20   def __init__(self, flag):\n\
         \x20       if flag:\n\
         \x20           self.h = C()\n\
         def f(b: Box):\n\
         \x20   b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// The value being replaced still supplies the right-hand side: the
/// binding takes effect when the assignment completes, not where its
/// target starts.
#[test]
fn rhs_reads_pre_assignment_state() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(x: Gadget):\n\
         \x20   x = C(x.m())\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// A closure copy reads the enclosing timeline, not the declaration:
/// the copy sees the value that actually reaches it.
#[test]
fn closure_copy_reads_enclosing_timeline() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def outer(x: Gadget):\n\
         \x20   x = C()\n\
         \x20   def inner():\n\
         \x20       y = x\n\
         \x20       y.m()\n\
         \x20   return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A module rebinding shadows the class table: a lambda named `C`
/// means no later `C()` constructs the class.
#[test]
fn module_lambda_shadows_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         C = lambda: Gadget()\n\
         def f():\n\
         \x20   x = C()\n\
         \x20   x.m()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "C"));
    assert!(tagged(calls, "__init__").is_empty());
    assert!(tagged(calls, "m").is_empty());
}

/// A module function shadows the class table: `def C` keeps its
/// function call, without the class's initializer.
#[test]
fn module_function_shadows_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def C():\n\
         \x20   return Gadget()\n\
         def f():\n\
         \x20   C()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "C"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// An async module function shadows the class table the same way.
#[test]
fn module_async_function_shadows_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         async def C():\n\
         \x20   return Gadget()\n\
         def f():\n\
         \x20   C()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "C"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A loop variable replaces the class name: neither the old method
/// tag nor the old initializer survives it.
#[test]
fn loop_variable_shadows_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   for C in [Gadget]:\n\
         \x20       C.m(C())\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(tagged(calls, "m").is_empty());
    assert!(tagged(calls, "__init__").is_empty());
}

/// A loop target in the constructor defeats the earlier proof: the
/// loop replaces the attribute with something unproven.
#[test]
fn loop_target_poison_in_init() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = C()\n\
         \x20       for self.h in [Gadget()]:\n\
         \x20           pass\n\
         def f(b: Box):\n\
         \x20   b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Assigning under an unknown annotation keeps no old proof: the
/// value proves, so an unproven value unproves.
#[test]
fn uncertain_annotation_defers_to_rhs() {
    let functions = functions_of_py(
        "from typing import Any\n\
         class Alias:\n\
         \x20   def process(self):\n\
         \x20       pass\n\
         class B:\n\
         \x20   def process(self):\n\
         \x20       pass\n\
         x: Alias = Alias()\n\
         x: Any = B()\n\
         def drive():\n\
         \x20   return x.process()\n",
    );
    assert!(tagged(calls_of(&functions, "drive"), "process").is_empty());
}

/// A copy after a nonlocal kill stays unknown: the kill lands before
/// the walks, so copies stamped while walking see it.
#[test]
fn nonlocal_copy_stays_unknown() {
    let functions = functions_of_py(
        "class Foo:\n\
         \x20   def process(self):\n\
         \x20       pass\n\
         \x20   def direct(self):\n\
         \x20       pass\n\
         def outer(x: Foo):\n\
         \x20   def inner():\n\
         \x20       nonlocal x\n\
         \x20       x = make()\n\
         \x20   inner()\n\
         \x20   y = x\n\
         \x20   y.process()\n\
         \x20   x.direct()\n",
    );
    let calls = calls_of(&functions, "outer");
    assert!(tagged(calls, "process").is_empty());
    assert!(tagged(calls, "direct").is_empty());
}

/// A nested construction belongs to its own function: the outer
/// function keeps its own class edge beside the nested one, one edge
/// per distinct class found.
#[test]
fn nested_construction_belongs_to_nested_function() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   def inner():\n\
         \x20       class Test:\n\
         \x20           pass\n\
         \x20       return Test()\n\
         \x20   class Test:\n\
         \x20       pass\n\
         \x20   return Test()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "__init__"),
        vec!["test.f.<locals>.Test".to_string()]
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "__init__"),
        vec!["test.f.<locals>.inner.<locals>.Test".to_string()]
    );
}

/// A loop kill shadows the class name even where no binding
/// timestamps it: only the post-loop value executes, never the class.
#[test]
fn loop_kill_shadows_class_name() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   class C:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   class Gadget:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   for i in range(2):\n\
         \x20       if i:\n\
         \x20           C.m()\n\
         \x20       C = Gadget\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A copy stamped while walking sees the loop head kill: the head
/// events land before the walk, not after it.
#[test]
fn loop_body_copy_of_rebound_name_stays_unknown() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   for i in items:\n\
         \x20       y = K()\n\
         \x20       K = wrap(K)\n\
         \x20       y.m()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(tagged(calls, "m").is_empty());
    assert!(tagged(calls, "__init__").is_empty());
}

/// A constructor copy through a killed-unknown head proves nothing:
/// the timeline's kill applies with no binding beside it.
#[test]
fn ctor_copy_through_killed_head_proves_nothing() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       for i in items:\n\
         \x20           self.made = C()\n\
         \x20           C = wrap(C)\n\
         \x20   def touch(self):\n\
         \x20       self.made.m()\n",
    );
    assert!(tagged(calls_of(&functions, "touch"), "m").is_empty());
}

/// A copy after the loop reads the killed name, not the pre-loop
/// proof: head events land before the walk, so stamps see them.
#[test]
fn post_loop_copy_of_rebound_name_stays_unknown() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   w = K()\n\
         \x20   for i in items:\n\
         \x20       w = wrap(w)\n\
         \x20   y = w\n\
         \x20   y.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// An uncertain re-annotation falls back to the right-hand side, not
/// the annotation: the field becomes Gadget under Any, so no C edge.
#[test]
fn uncertain_annotation_falls_back_to_rhs() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         from typing import Any\n\
         class Box:\n\
         \x20def __init__(self):\n\
         \x20\x20self.h=C()\n\
         \x20\x20self.h: Any=Gadget()\n\
         def f(b:Box): b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `return` on one path suppresses the write below it: the early
/// return keeps Gadget, so no C edge.
#[test]
fn early_return_suppresses_later_write() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Box:\n\
         \x20h=Gadget()\n\
         \x20def __init__(self,flag):\n\
         \x20\x20if flag: return\n\
         \x20\x20self.h=C()\n\
         def f(b:Box): b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `with` body is conditional: the suppressed write never proves,
/// so no C edge.
#[test]
fn with_body_write_stays_conditional() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Suppress:\n\
         \x20def __enter__(self): return self\n\
         \x20def __exit__(self,*args): return True\n\
         def boom(): raise RuntimeError()\n\
         class Box:\n\
         \x20h=Gadget()\n\
         \x20def __init__(self):\n\
         \x20\x20with Suppress():\n\
         \x20\x20\x20boom()\n\
         \x20\x20\x20self.h=C()\n\
         def f(b:Box): b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A nested function that never runs inside the enclosing body sees
/// the final state: the late outer write proves C at call time.
#[test]
fn escaped_closure_sees_final_enclosing_state() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A nested `def` shadows a same-scope class for later reads: the
/// call stays a plain row with no constructor edge.
#[test]
fn nested_def_name_shadows_local_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20class K:\n\
         \x20\x20def __init__(self): pass\n\
         \x20def K(): return Gadget()\n\
         \x20return K()\n",
    );
    let calls = calls_of(&functions, "outer");
    assert!(has_plain(calls, "K"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A loop-head kill shadows the class name for sites the loop can
/// reach back over: only Gadget.m executes, so no C edge.
#[test]
fn loop_kill_shadows_class_name_for_reached_sites() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20class C:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20class Gadget:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20for i in range(2):\n\
         \x20\x20if i: C.m()\n\
         \x20\x20C=Gadget\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A parameter annotation evaluates where the function is defined:
/// the local class does not capture the annotation's spelling.
#[test]
fn annotation_spelling_belongs_to_def_scope() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(x: C):\n\
         \x20   class C:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A constructor in nested scope attributes to the nested class:
/// each `Test()` meets the definition enclosing its site.
#[test]
fn nested_construction_belongs_to_nested_scope() {
    let functions = functions_of_py(
        "def outer():\n\
         \x20   def inner():\n\
         \x20       class Test:\n\
         \x20           pass\n\
         \x20       return Test()\n\
         \x20   class Test:\n\
         \x20       pass\n\
         \x20   return Test()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "outer"), "__init__"),
        vec!["test.outer.<locals>.Test".to_string()]
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "__init__"),
        vec!["test.outer.<locals>.inner.<locals>.Test".to_string()]
    );
}

/// A conditional `def` shadows a module class: the name may hold a
/// function at runtime, so no constructor edge.
#[test]
fn conditional_def_shadows_module_class() {
    let functions = functions_of_py(
        "class K:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         if cond:\n\
         \x20   def K():\n\
         \x20       pass\n\
         def f():\n\
         \x20   return K()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "K"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A static call through an unbound class name records qualified:
/// the spelling meets its definition, not the bare name.
#[test]
fn unbound_class_spelling_records_qualified() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   @staticmethod\n\
         \x20   def m():\n\
         \x20       pass\n\
         def f():\n\
         \x20   C.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// An assigned value overwrites its annotation: `p: K = K()` builds
/// the local class, not the annotation's spelling.
#[test]
fn assigned_value_governs_over_annotation() {
    let functions = functions_of_py(
        "class K:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(p: K):\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   p: K = K()\n\
         \x20   p.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// The same without an annotation: the built local class proves.
#[test]
fn assigned_local_class_proves_without_annotation() {
    let functions = functions_of_py(
        "def f(p):\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   p = K()\n\
         \x20   p.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// At module level the value governs too: `x: C = Gadget()` holds Gadget.
#[test]
fn module_value_governs_over_annotation() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x: C = Gadget()\n\
         def f():\n\
         \x20   x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// An alias invoked before the final write sees the early value as
/// well as the late one: `alias()` runs the closure while Gadget holds.
#[test]
fn closure_alias_invocation_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20alias=inner\n\
         \x20alias()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A direct capture reads the same final state a copy does: the
/// call-site lookup shares the capture resolver.
#[test]
fn direct_capture_sees_final_write() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20x.m()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.C".to_string()]
    );
}

/// An escape before the last write invalidates the final state: the
/// flag permits either Gadget or C.
#[test]
fn early_escape_invalidates_final_state() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget, flag):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20if flag: return inner\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A copy preserves annotation identity: the object still belongs to
/// the definition's class, not the body's same-named one.
#[test]
fn annotation_copy_preserves_identity() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(x: C):\n\
         \x20   class C:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   y = x\n\
         \x20   y.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A closure passed to another call may run synchronously: `map`
/// runs it while Gadget holds.
#[test]
fn closure_map_argument_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20list(map(inner, [1]))\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A decorator call runs at definition time: `@inner()` sees Gadget.
#[test]
fn closure_decorator_call_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20@inner()\n\
         \x20def deco(): pass\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// Applying a decorator invokes it at definition time too: a bare
/// `@inner` runs while Gadget holds.
#[test]
fn closure_bare_decorator_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20@inner\n\
         \x20def deco(): pass\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// Yielding before the last write escapes early: the consumer may
/// resume before C lands.
#[test]
fn closure_yield_before_write_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20yield inner\n\
         \x20x=C()\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// Yielding after the last write escapes final: nothing overwrites C
/// before the consumer resumes.
#[test]
fn closure_yield_after_write_sees_final() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20x=C()\n\
         \x20yield inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.C".to_string()]
    );
}

/// Calling through an alias runs the closure mid-body: `g()` sees Gadget.
#[test]
fn closure_alias_call_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20g=inner\n\
         \x20g()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A sibling body runs on unknown timing: a call there sees Gadget.
#[test]
fn closure_sibling_call_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20class K:\n\
         \x20\x20def go(self):\n\
         \x20\x20\x20inner()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A method-style invocation runs it too: `K().inner()` sees Gadget.
#[test]
fn closure_method_call_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20class K:\n\
         \x20\x20def inner(self):\n\
         \x20\x20\x20y=x\n\
         \x20\x20\x20y.m()\n\
         \x20K().inner()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// An invoked closure with a conflicting later write proves nothing:
/// the mid-body call sees Gadget, later ones C.
#[test]
fn invoked_closure_conflict_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20inner()\n\
         \x20x=C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A loop write after the definition keeps the capture uncertain: an
/// empty first trip still sees Gadget.
#[test]
fn loop_write_after_def_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20for i in r:\n\
         \x20\x20x=f(i)\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// Two constructions of one class file one edge: the edge names the
/// (caller, initializer) pair, not each site.
#[test]
fn double_construction_files_one_edge() {
    let functions = functions_of_py(
        "class K:\n\
         \x20   pass\n\
         def f():\n\
         \x20   K()\n\
         \x20   K()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "__init__"),
        vec!["test.K".to_string()]
    );
}

/// A copy of a loop-killed name with no binding proves nothing: the
/// head kill owns the name, not the module class.
#[test]
fn loop_head_copy_without_binding_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   for i in r:\n\
         \x20       C = wrap(C)\n\
         \x20       y = C\n\
         \x20       y.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// An invoked closure after a loop write sees the last trip's value,
/// which the loop may never produce: unknown either way.
#[test]
fn invoked_loop_write_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def __init__(self,*a): pass\n\
         \x20def m(self): pass\n\
         def outer(x:Gadget):\n\
         \x20def inner():\n\
         \x20\x20y=x\n\
         \x20\x20y.m()\n\
         \x20for i in r:\n\
         \x20\x20x=f(i)\n\
         \x20inner()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A loop-defined function shadows its class for later reads: the
/// loop may bind the function, so no constructor edge.
#[test]
fn loop_defined_function_shadows_class() {
    let functions = functions_of_py(
        "class K:\n\
         \x20   pass\n\
         def f():\n\
         \x20   for i in r:\n\
         \x20       def K(): pass\n\
         \x20   K()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(has_plain(calls, "K"));
    assert!(tagged(calls, "__init__").is_empty());
}

/// A conditional class over a proven binding clobbers it for
/// readers: the name may hold either value, so no member edge.
#[test]
fn conditional_class_clobbers_member_read() {
    let functions = functions_of_py(
        "class Klass:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         K: Klass = make()\n\
         if cond:\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         def f():\n\
         \x20   K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A raise before a write never completes past it, but the write
/// still lands on every completing path: the edge survives.
#[test]
fn raise_before_write_keeps_edge() {
    let functions = functions_of_py(
        "class Condition:\n\
         \x20   def hold(self):\n\
         \x20       pass\n\
         class Barrier:\n\
         \x20   def __init__(self, parties):\n\
         \x20       if parties < 1: raise ValueError()\n\
         \x20       self._cond = Condition()\n\
         \x20   def pause(self):\n\
         \x20       self._cond.hold()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "pause"), "hold"),
        vec!["test.Condition".to_string()]
    );
}

/// A class defined in a loop body constructs each trip: the edge
/// names the loop-local class.
#[test]
fn loop_defined_class_constructs() {
    let functions = functions_of_py(
        "def f():\n\
         \x20   for i in r:\n\
         \x20       class K:\n\
         \x20           pass\n\
         \x20       return K()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "__init__"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A straight-line class overwrites its function binding: the later
/// read sees the class, not the factory value.
#[test]
fn function_straight_class_overwrites_binding() {
    let functions = functions_of_py(
        "class Klass:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   K = make()\n\
         \x20   class K:\n\
         \x20       def m(self):\n\
         \x20           pass\n\
         \x20   K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A conditional class over a function binding kills it: the branch
/// may or may not run, so no edge.
#[test]
fn function_conditional_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   K = Alias()\n\
         \x20   if cond:\n\
         \x20       class K:\n\
         \x20           def m(self):\n\
         \x20               pass\n\
         \x20   K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A copy after a conditional class stays unknown too: the kill
/// shadows the proven binding the copy would otherwise keep.
#[test]
fn copy_after_conditional_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f(c):\n\
         \x20   K = Alias()\n\
         \x20   if c:\n\
         \x20       class K:\n\
         \x20           def m(self):\n\
         \x20               pass\n\
         \x20   y = K\n\
         \x20   y.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A straight-line class clobbers a proven module binding: the class
/// table answers fresh instead of the stale value.
#[test]
fn module_straight_class_clobbers_binding() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         K = Alias()\n\
         class K:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.K".to_string()]
    );
}

/// A suppressed `with` write to a local never proves: the old value
/// survives the exception, so no edge.
#[test]
fn with_suppressed_local_write_stays_unknown() {
    let functions = functions_of_py(
        "class Suppress:\n\
         \x20   def __enter__(self):\n\
         \x20       return self\n\
         \x20   def __exit__(self, *a):\n\
         \x20       return True\n\
         def boom():\n\
         \x20   raise RuntimeError()\n\
         class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         def f():\n\
         \x20   x = Gadget()\n\
         \x20   with Suppress():\n\
         \x20       boom()\n\
         \x20       x = C()\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A module `Any` falls back to its value: the annotation states
/// nothing, so the proven right-hand side governs.
#[test]
fn module_any_falls_back_to_rhs() {
    let functions = functions_of_py(
        "from typing import Any\n\
         class Gadget:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x: Any = Gadget()\n\
         def f():\n\
         \x20   x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// A qualified annotation defers to a proven local value: the
/// attribute holds what the constructor built, not the import.
#[test]
fn attr_qualified_annotation_defers_to_value() {
    let functions = functions_of_py(
        "import mod\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       class K:\n\
         \x20           def m(self):\n\
         \x20               pass\n\
         \x20       self.h: mod.K = K()\n\
         \x20   def touch(self):\n\
         \x20       self.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["test.Box.__init__.<locals>.K".to_string()]
    );
}

/// A module annotation with an unproven value still qualifies: the
/// spelling names the same-file class, so the edge meets it.
#[test]
fn module_annotation_qualifies_same_file_class() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         x: C = make()\n\
         def f():\n\
         \x20   x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A dotted base resolving as-written still qualifies: the owner
/// must spell the class for the attribute table to hit it.
#[test]
fn dotted_base_qualifies_for_attr_lookup() {
    let functions = functions_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = C()\n\
         b: Box = make()\n\
         def f():\n\
         \x20   b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A class defined after the nested function takes the name where
/// every escape follows it: the stale parameter type must not win.
#[test]
fn post_definition_class_takes_escaped_direct_read() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20x.m()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// The same, through a copy: copies and direct reads share the
/// capture resolver, so both see the later class.
#[test]
fn post_definition_class_takes_escaped_copy() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20y = x\n\
         \x20\x20y.m()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// A class body binds the class namespace, never the enclosing
/// one: a class-level write in a loop does not rebind the outer
/// name.
#[test]
fn class_body_write_in_loop_keeps_outer_proof() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def f(w: C):\n\
         \x20for i in range(2):\n\
         \x20\x20class K:\n\
         \x20\x20\x20w = Gadget()\n\
         \x20w.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// The same for a method name: defining `w` as a method does not
/// rebind the enclosing `w`.
#[test]
fn class_method_name_in_loop_keeps_outer_proof() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def f(w: C):\n\
         \x20for i in range(2):\n\
         \x20\x20class K:\n\
         \x20\x20\x20def w(self): pass\n\
         \x20w.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.C".to_string()]
    );
}

/// A bare annotation statement binds nothing: the first parameter
/// reads no type from it, wherever the annotation stands.
#[test]
fn bare_body_annotation_seeds_no_parameter() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def f(x):\n\
         \x20x.m()\n\
         \x20x: C\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A class-level value governs its annotation: `h: C = Gadget()`
/// constructs Gadget, not C.
#[test]
fn class_attribute_value_governs_over_annotation() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         class Box:\n\
         \x20h: C = Gadget()\n\
         def f(b: Box):\n\
         \x20b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// An invocation through an alias chain still invokes: the closure
/// runs before the last write, so disagreeing values stay unknown.
#[test]
fn alias_chain_invocation_forces_set_rule() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20x.m()\n\
         \x20a = inner\n\
         \x20b = a\n\
         \x20b()\n\
         \x20x = C()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A plain method's non-`self` first parameter is ordinary: without
/// an annotation it proves nothing, even inside a class.
#[test]
fn plain_method_non_self_first_param_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Box:\n\
         \x20def f(x):\n\
         \x20\x20x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A later class binds the name where nothing else does: with no
/// other binding and an escape after it, the capture is the class.
#[test]
fn post_definition_class_binds_unbound_name() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20def inner():\n\
         \x20\x20y = x\n\
         \x20\x20y.m()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return inner\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// A later class races a mid-body invocation: the invocation may
/// predate the class, so the capture stays unknown.
#[test]
fn post_definition_class_unproves_invoked_capture() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20y = x\n\
         \x20\x20y.m()\n\
         \x20inner()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A store into a container smuggles the closure: the call through
/// it may predate the last write, so the vote decides.
#[test]
fn container_store_before_write_forces_set_rule() {
    for body in [
        "hs = [g]\n hs[0]()\n",
        "o.cb = g\n o.fire()\n",
        "d['k'] = g\n d['k']()\n",
    ] {
        let functions = functions_of_py(&format!(
            "class Alias:\n\
             \x20def m(self): pass\n\
             class B:\n\
             \x20def m(self): pass\n\
             def outer():\n\
             \x20x = Alias()\n\
             \x20def g():\n\
             \x20\x20x.m()\n\
             \x20{body}\
             \x20x = B()\n\
             \x20return hs\n",
        ));
        assert!(
            tagged(calls_of(&functions, "g"), "m").is_empty(),
            "smuggled closure must stay unknown: {body}"
        );
    }
}

/// A class after the definition takes a direct read where the
/// escape follows it.
#[test]
fn post_definition_class_takes_direct_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20class x:\n\
         \x20\x20def m(self): pass\n\
         \x20return g\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// A class after the definition races a mid-body invocation: the
/// call may predate the class, so the capture stays unknown.
#[test]
fn post_definition_class_unproves_invoked_direct_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20g()\n\
         \x20class x:\n\
         \x20\x20def m(self): pass\n\
         \x20g()\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A class before the definition takes the name where the escape
/// follows the write.
#[test]
fn pre_definition_class_takes_escaped_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20class x:\n\
         \x20\x20def m(self): pass\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20return g\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// A loop class over a proven binding kills reads in the loop: the
/// later trips see the class, the first sees the value.
#[test]
fn loop_class_over_binding_kills_loop_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20x = Alias()\n\
         \x20for i in r:\n\
         \x20\x20x.m()\n\
         \x20\x20class x:\n\
         \x20\x20\x20def m(self): pass\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// The same for a `while` loop.
#[test]
fn while_class_over_binding_kills_loop_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20x = Alias()\n\
         \x20while r:\n\
         \x20\x20x.m()\n\
         \x20\x20class x:\n\
         \x20\x20\x20def m(self): pass\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A read after the loop stays unknown too: zero trips keep the
/// value, trips take the class.
#[test]
fn loop_class_over_binding_kills_post_loop_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20x = Alias()\n\
         \x20for i in r:\n\
         \x20\x20class x:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A loop class over a parameter kills the same way: zero trips
/// keep the argument, trips take the class.
#[test]
fn loop_class_over_parameter_kills_read() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(x, r):\n\
         \x20for i in r:\n\
         \x20\x20class x:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A loop class with no other binding still proves: redefining the
/// same class each trip keeps the class.
#[test]
fn loop_class_without_binding_still_proves() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class x:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20\x20x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.x".to_string()]
    );
}

/// A `with` body runs in order: a read after its write sees the
/// write, while a read after the `with` stays unknown.
#[test]
fn with_body_read_sees_body_write() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(lock):\n\
         \x20with lock:\n\
         \x20\x20x = Alias()\n\
         \x20\x20x.m()\n\
         \x20x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Alias".to_string()]
    );
}

/// A `with` write over a prior binding stays unknown after the
/// `with`: skipping the body keeps the old value.
#[test]
fn with_write_over_binding_stays_unknown_after() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20x = Alias()\n\
         \x20with sup():\n\
         \x20\x20x = B()\n\
         \x20x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `with` write with no prior binding stays unknown after it.
#[test]
fn with_write_without_binding_stays_unknown_after() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(lock):\n\
         \x20with lock:\n\
         \x20\x20x = Alias()\n\
         \x20x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A class the `with` body defines proves for reads inside it.
#[test]
fn with_body_class_proves_inside() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(cm):\n\
         \x20K = Alias()\n\
         \x20with cm:\n\
         \x20\x20class K:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20\x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// An escape straddling a straight class sees either value: the
/// yield may run before the class, the return sees it after.
#[test]
fn straddling_escape_unproves_capture() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20yield g\n\
         \x20class x:\n\
         \x20\x20def m(self): pass\n\
         \x20return g\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A sibling that smuggles the closure forces the vote: the call
/// through it may predate the last write.
#[test]
fn sibling_smuggled_call_forces_set_rule() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20def h():\n\
         \x20\x20return g\n\
         \x20h()()\n\
         \x20x = B()\n\
         \x20return h\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A set-rule vote still prefers the in-window straight class over
/// a disagreeing binding: invocations after the class see it.
#[test]
fn set_rule_prefers_in_window_class() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20class x:\n\
         \x20\x20def m(self): pass\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20g()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// A nonlocal write from a sibling scope kills the capture: the
/// sibling may run at any time.
#[test]
fn nonlocal_sibling_write_kills_capture() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20def h():\n\
         \x20\x20nonlocal x\n\
         \x20\x20x = B()\n\
         \x20return g, h\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A `return` in an `if` suppresses the write below it in a
/// constructor: the attribute keeps the earlier proof.
#[test]
fn return_in_if_keeps_earlier_attr_proof() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         class K:\n\
         \x20def __init__(self, c):\n\
         \x20\x20self.h = Alias()\n\
         \x20\x20if c:\n\
         \x20\x20\x20return\n\
         \x20\x20self.h = B()\n\
         \x20def use(self):\n\
         \x20\x20self.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "use"), "m").is_empty());
}

/// A `with` write in a constructor stays conditional: the body may
/// never complete.
#[test]
fn with_write_in_init_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         class K:\n\
         \x20def __init__(self, lock):\n\
         \x20\x20with lock:\n\
         \x20\x20\x20self.h = Alias()\n\
         \x20def use(self):\n\
         \x20\x20self.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "use"), "m").is_empty());
}

/// A `with` overwrite in a constructor stays unknown with the
/// earlier proof: either may survive.
#[test]
fn with_overwrite_in_init_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         class K:\n\
         \x20def __init__(self, lock):\n\
         \x20\x20self.h = Alias()\n\
         \x20\x20with lock:\n\
         \x20\x20\x20self.h = B()\n\
         \x20def use(self):\n\
         \x20\x20self.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "use"), "m").is_empty());
}

/// An escape after the last write keeps it even where the first
/// value never proved: the write dominates.
#[test]
fn escape_after_write_keeps_unproven_initial() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = mk()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20x = Alias()\n\
         \x20return g\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.Alias".to_string()]
    );
}

/// A two-level capture keeps the final module-visible value: both
/// escapes follow the last write.
#[test]
fn two_level_capture_keeps_final_write() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def e():\n\
         \x20x = Alias()\n\
         \x20def outer():\n\
         \x20\x20def g():\n\
         \x20\x20\x20x.m()\n\
         \x20\x20return g\n\
         \x20x = B()\n\
         \x20return outer\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.B".to_string()]
    );
}

/// A two-level capture with an early invocation stays unknown: the
/// inner call predates the last write.
#[test]
fn two_level_capture_with_early_invoke_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def e():\n\
         \x20x = Alias()\n\
         \x20def outer():\n\
         \x20\x20def g():\n\
         \x20\x20\x20x.m()\n\
         \x20\x20g()\n\
         \x20outer()\n\
         \x20x = B()\n\
         \x20return outer\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A nested class still qualifies an annotation at the definition:
/// the signature names the class beside it.
#[test]
fn nested_class_annotation_qualifies_at_def() {
    let functions = functions_of_py(
        "class Outer:\n\
         \x20   class Alias:\n\
         \x20       def m(self): pass\n\
         \x20   def f(self, x: Alias):\n\
         \x20       x.m()\n\
         \x20       def g():\n\
         \x20           x.m()\n\
         \x20       return g\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Outer.Alias".to_string()]
    );
}

/// A `try` with a class in each arm stays unknown: either arm may
/// run, and neither dominates.
#[test]
fn try_except_double_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20try:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20except E:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A staticmethod's unproven body annotation proves nothing: the
/// value never resolves, and parameters seed no body facts.
#[test]
fn staticmethod_unproven_body_annotation_proves_nothing() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         class K:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def s(x):\n\
         \x20\x20\x20x.m()\n\
         \x20\x20\x20x: Alias = mk()\n",
    );
    assert!(tagged(calls_of(&functions, "s"), "m").is_empty());
}

/// A module loop class over a proven binding stays unknown: trips
/// take the class, zero trips keep the value.
#[test]
fn module_loop_class_over_binding_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         x = Alias()\n\
         for i in r:\n\
         \x20   class x:\n\
         \x20       def m(self): pass\n\
         def f():\n\
         \x20   x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A method call on the closure invokes it: the call through the
/// attribute head predates the last write, so the vote decides.
#[test]
fn method_call_on_closure_forces_set_rule() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer(o):\n\
         \x20x = Alias()\n\
         \x20def g():\n\
         \x20\x20x.m()\n\
         \x20o.g()\n\
         \x20x = B()\n\
         \x20return g\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A call through an alias container before a later class sees the
/// old value: the early invocation and the late escape disagree.
#[test]
fn invocation_through_alias_container_before_class_stays_unknown() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20return x.m()\n\
         \x20a = inner\n\
         \x20b = a\n\
         \x20early = [b][0]()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return early, inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A transitive alias returned after a straight class escapes with
/// the class: every use sees the final state.
#[test]
fn transitive_alias_returned_after_class_proves_class() {
    let functions = functions_of_py(
        "class Gadget:\n\
         \x20def m(self): pass\n\
         def outer(x: Gadget):\n\
         \x20def inner():\n\
         \x20\x20return x.m()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20a = inner\n\
         \x20b = a\n\
         \x20return b\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "inner"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}

/// An unknown class-body write clears the proof instead of keeping
/// the earlier value.
#[test]
fn class_body_unknown_write_clears_attribute() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         def make_d():\n\
         \x20return Gadget()\n\
         class Box:\n\
         \x20h = C()\n\
         \x20h = make_d()\n\
         def f(b: Box):\n\
         \x20return b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A bare annotation assigns nothing: the earlier value stands.
#[test]
fn class_body_bare_annotation_keeps_value() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         class Box:\n\
         \x20h = Gadget()\n\
         \x20h: C\n\
         def f(b: Box):\n\
         \x20return b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// A `with` body that may not run leaks its class past the end: the
/// direct read sees either owner.
#[test]
fn with_body_class_leaks_past_end_for_direct_read() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Suppress:\n\
         \x20def __enter__(self):\n\
         \x20\x20return self\n\
         \x20def __exit__(self, *a):\n\
         \x20\x20return True\n\
         def f(skip):\n\
         \x20x = C()\n\
         \x20with Suppress():\n\
         \x20\x20if skip:\n\
         \x20\x20\x20raise ValueError()\n\
         \x20\x20class x:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20return x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A copy after such a `with` copies either owner: the read through
/// it stays unknown too.
#[test]
fn with_body_class_leaks_past_end_for_copy() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Suppress:\n\
         \x20def __enter__(self):\n\
         \x20\x20return self\n\
         \x20def __exit__(self, *a):\n\
         \x20\x20return True\n\
         def f(skip):\n\
         \x20x = C()\n\
         \x20with Suppress():\n\
         \x20\x20if skip:\n\
         \x20\x20\x20raise ValueError()\n\
         \x20\x20class x:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20y = x\n\
         \x20return y.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A class body reads module names at definition time: a later
/// rebinding must not leak into it.
#[test]
fn module_class_body_reads_at_definition_time() {
    let functions = functions_of_py(
        "class Gadget:\n\
         \x20def m(self): pass\n\
         k = Gadget()\n\
         class Box:\n\
         \x20h = k\n\
         class k:\n\
         \x20@staticmethod\n\
         \x20def m(): pass\n\
         def f(b: Box):\n\
         \x20return b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// A decorated module class rebinds its name: the old binding dies.
#[test]
fn decorated_module_class_rebinds_name() {
    let functions = functions_of_py(
        "class Gadget:\n\
         \x20def m(self): pass\n\
         def identity(x):\n\
         \x20return x\n\
         k = Gadget()\n\
         @identity\n\
         class k:\n\
         \x20@staticmethod\n\
         \x20def m(): pass\n\
         def f():\n\
         \x20return k.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.k".to_string()]
    );
}

/// A bare module annotation assigns nothing: the earlier value stands.
#[test]
fn module_bare_annotation_keeps_value() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Gadget:\n\
         \x20def m(self): pass\n\
         x = Gadget()\n\
         x: C\n\
         def f():\n\
         \x20return x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Gadget".to_string()]
    );
}

/// A decorated closure may fire before the last write: the
/// decorator runs at definition time, so the vote decides.
#[test]
fn decorated_closure_forces_set_rule() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer(reg):\n\
         \x20x = Alias()\n\
         \x20@reg\n\
         \x20def g():\n\
         \x20\x20return x.m()\n\
         \x20reg.fire()\n\
         \x20x = B()\n\
         \x20return g\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A class nested in a function reads the function's locals at its
/// definition: the module value must not leak past the shadow.
#[test]
fn nested_class_body_reads_enclosing_locals() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20v = Alias()\n\
         \x20class Box:\n\
         \x20\x20h = v\n\
         \x20b = Box()\n\
         \x20b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "mk"), "m"),
        vec!["test.Alias".to_string()]
    );
}

/// A loop that rebinds the name after the class still disagrees:
/// trips see the rebinding, zero trips keep the class.
#[test]
fn loop_rebind_after_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20z = 1\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20for i in r:\n\
         \x20\x20K = B()\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `nonlocal` write runs when its function runs: the class never
/// dominates it, wherever it stands.
#[test]
fn nonlocal_write_after_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20z = 1\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20def h():\n\
         \x20\x20nonlocal K\n\
         \x20\x20K = B()\n\
         \x20h()\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "outer"), "m").is_empty());
}

/// A `while` loop rebinds the same way a `for` loop does: the class
/// loses to the later write on every trip but the zeroth.
#[test]
fn while_rebind_after_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20z = 1\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20while r:\n\
         \x20\x20K = B()\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A value the loop body writes before the read kills it with
/// the class: the head kill stands for next-iteration writes
/// wherever the write sits, so the in-loop read stays unknown
/// though it sees only the write — a precision loss.
#[test]
fn loop_body_write_after_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20\x20K = Alias()\n\
         \x20\x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// The same write kills reads past the loop too, though trips keep
/// the write: the head kill shadows the read and the gate cannot
/// order the write past the class, so the empty answer is a
/// precision loss.
#[test]
fn loop_body_write_kills_reads_past_loop() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20\x20K = Alias()\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A loop class over nothing but a module global still runs each
/// trip: in-loop reads prove the class.
#[test]
fn loop_class_over_global_proves_in_loop() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20\x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A copy after a straight class copies the class: copies and
/// direct reads agree.
#[test]
fn copy_after_straight_class_proves_class() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20K = Alias()\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20y = K\n\
         \x20y.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A `with` body that may raise before its class leaks the class:
/// the direct read sees either owner.
#[test]
fn with_class_after_raise_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f(cm):\n\
         \x20K = Alias()\n\
         \x20with cm:\n\
         \x20\x20boom()\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A closure over such a `with` class escapes either owner: the
/// class may never have run.
#[test]
fn capture_of_with_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer(cm):\n\
         \x20K = Alias()\n\
         \x20with cm:\n\
         \x20\x20boom()\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20def g():\n\
         \x20\x20K.m()\n\
         \x20return g\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A decorated module class rebinds its name even over a binding:
/// the old value dies with the decoration.
#[test]
fn decorated_module_class_over_binding_rebinds() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         @dec\n\
         class K:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.K".to_string()]
    );
}

/// The same decoration inside a function rebinds the same way.
#[test]
fn decorated_function_class_over_binding_rebinds() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20K = Alias()\n\
         \x20@dec\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// An unbound name with a straight class after the inner definition
/// proves for escapes past it: every use sees the final state.
#[test]
fn unbound_name_post_class_escape_proves_class() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20def g():\n\
         \x20\x20return x.m()\n\
         \x20class x:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return g\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "m"),
        vec!["test.outer.<locals>.x".to_string()]
    );
}
/// A method defined under a conditional still captures by reference:
/// a later rebinding reaches it, so a pre-rebinding call proves nothing.
#[test]
fn method_capture_past_conditional_rebind_stays_unknown() {
    let functions = functions_of_py(
        "def call(box): return box.g()\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20class Box:\n\
         \x20\x20if True:\n\
         \x20\x20\x20def g(self): return x.m()\n\
         \x20early = call(Box())\n\
         \x20x = B()\n\
         \x20return early, Box()\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A class-local write shadows the function for later reads in the
/// body: the value loads class-scoped, so the function never answers.
#[test]
fn class_namespace_reads_class_local_first() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20v = Alias()\n\
         \x20class Box:\n\
         \x20\x20v = B()\n\
         \x20\x20h = v\n\
         \x20b = Box()\n\
         \x20return b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "mk"), "m"),
        vec!["test.B".to_string()]
    );
}

/// A `global` in a class body routes that body's reads to the module,
/// past the enclosing function's locals; the declaration alone rebinds
/// nothing, so the module proof stands.
#[test]
fn class_body_global_reads_module() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20v = Alias()\n\
         \x20class Box:\n\
         \x20\x20global v\n\
         \x20\x20h = v\n\
         \x20b = Box()\n\
         \x20return b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "mk"), "m"),
        vec!["test.B".to_string()]
    );
}

/// A later class-local write shadows the function even for reads
/// before it in the body: the name loads class-scoped throughout.
#[test]
fn class_body_late_write_shadows_function() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20v = Alias()\n\
         \x20class Box:\n\
         \x20\x20h = v\n\
         \x20\x20v = Alias()\n\
         \x20b = Box()\n\
         \x20return b.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "mk"), "m"),
        vec!["test.B".to_string()]
    );
}

/// A body that writes through its own `global` rebinds the module:
/// readers past the definition prove nothing.
#[test]
fn class_body_global_write_rebinds_module() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20class Box:\n\
         \x20\x20global v\n\
         \x20\x20v = Alias()\n\
         \x20return v.m()\n",
    );
    assert!(tagged(calls_of(&functions, "mk"), "m").is_empty());
}

/// A loop class over an explicit global still runs each trip: the
/// else clause runs after the trips, where zero trips keep the
/// module value, so reads in it prove nothing.
#[test]
fn explicit_global_loop_class_in_else_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20global K\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20else:\n\
         \x20\x20return K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Reads past a loop class over an explicit global prove nothing:
/// zero trips keep the module value.
#[test]
fn explicit_global_loop_class_past_exit_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20global K\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20return K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// The loop-else clause runs after the trips, where zero trips leave
/// the name unbound: reads in it prove nothing, the way reads past
/// the loop prove nothing.
#[test]
fn loop_class_in_else_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20else:\n\
         \x20\x20return K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A straight class opening its body dominates the reads after it,
/// past the module binding it shadows.
#[test]
fn straight_class_opening_body_proves() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f():\n\
         \x20class K:\n\
         \x20\x20@staticmethod\n\
         \x20\x20def m(): pass\n\
         \x20return K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A later straight redefinition wins: sequential classes leave the
/// last one standing, as at runtime.
#[test]
fn class_redefined_past_with_proves() {
    let functions = functions_of_py(
        "def f(cm):\n\
         \x20with cm:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "__init__"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A bare annotation assigns nothing: the instance never gains the
/// attribute, so member reads through it prove nothing.
#[test]
fn pure_bare_annotation_proves_nothing() {
    let functions = functions_of_py(
        "class C:\n\
         \x20def m(self): pass\n\
         class Box:\n\
         \x20h: C\n\
         def f(b):\n\
         \x20return b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A method under a conditional in its class still counts as a
/// mention at its definition: the gate fires on the pre-rebinding
/// construction, so the read proves nothing.
#[test]
fn method_capture_under_conditional_def_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20class H:\n\
         \x20\x20if True:\n\
         \x20\x20\x20def __init__(self):\n\
         \x20\x20\x20\x20x.m()\n\
         \x20H()\n\
         \x20x = B()\n\
         \x20return H\n",
    );
    assert!(tagged(calls_of(&functions, "__init__"), "m").is_empty());
}

/// A direct method counts the same: construction before the last
/// write mentions the captured name early.
#[test]
fn method_capture_past_rebind_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def outer():\n\
         \x20x = Alias()\n\
         \x20class H:\n\
         \x20\x20def __init__(self):\n\
         \x20\x20\x20x.m()\n\
         \x20H()\n\
         \x20x = B()\n\
         \x20return H\n",
    );
    assert!(tagged(calls_of(&functions, "__init__"), "m").is_empty());
}

/// An unannotated parameter proves nothing, so a class value reading
/// it proves nothing: the unknown local stops the lookup instead of
/// falling through to the module.
#[test]
fn class_value_reads_parameter_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk(v):\n\
         \x20class Box:\n\
         \x20\x20h = v\n\
         \x20b = Box()\n\
         \x20b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "mk"), "m").is_empty());
}

/// A function-local class never reads as the module: the name binds
/// the function, so a class value reading it proves nothing.
#[test]
fn class_value_reads_local_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20class v:\n\
         \x20\x20def m(self): pass\n\
         \x20class Box:\n\
         \x20\x20h = v\n\
         \x20b = Box()\n\
         \x20b.h.m()\n",
    );
    assert!(tagged(calls_of(&functions, "mk"), "m").is_empty());
}

/// An outer function's local owns the name before the module does:
/// a class value reading through the scope chain proves nothing.
#[test]
fn class_value_reads_outer_local_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         v = B()\n\
         def mk():\n\
         \x20v = Alias()\n\
         \x20def inner():\n\
         \x20\x20class Box:\n\
         \x20\x20\x20h = v\n\
         \x20\x20b = Box()\n\
         \x20\x20b.h.m()\n\
         \x20return inner\n",
    );
    assert!(tagged(calls_of(&functions, "inner"), "m").is_empty());
}

/// A `global` class with a call between its definition and the read
/// proves nothing: the call may rebind the module through any
/// global write, so the consult skips declared names.
#[test]
fn global_class_with_intervening_call_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def h():\n\
         \x20global K\n\
         \x20K = B()\n\
         def f():\n\
         \x20global K\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20h()\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Without the call the class would prove, but the consult skips
/// declared names uniformly: a call-aware rule that keeps this edge
/// is future work.
#[test]
fn global_class_without_call_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f():\n\
         \x20global K\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// An escaping closure past a loop class sees the exit kill through
/// the enclosing timeline: zero trips keep the global, so the read
/// proves nothing.
#[test]
fn loop_class_capture_past_exit_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20def g():\n\
         \x20\x20K.m()\n\
         \x20return g\n",
    );
    assert!(tagged(calls_of(&functions, "g"), "m").is_empty());
}

/// A read before a later class in its scope proves nothing through
/// the module: the later class races it, so a function-local name
/// must not answer with the module binding.
#[test]
fn read_before_later_class_stays_unknown() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f():\n\
         \x20K.m()\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A loop class over an explicit global still proves in the loop:
/// the loop gate owns trip uncertainty, so the declared skip stops
/// at straight-line classes.
#[test]
fn explicit_global_loop_class_in_loop_proves() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(r):\n\
         \x20global K\n\
         \x20for i in r:\n\
         \x20\x20class K:\n\
         \x20\x20\x20@staticmethod\n\
         \x20\x20\x20def m(): pass\n\
         \x20\x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// Sequential redefinitions leave the last one standing: a value
/// write between two classes does not stop the later one.
#[test]
fn class_redefined_after_rebind_proves() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K = B()\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A copy after the later definition reads it, not the write between.
#[test]
fn copy_after_redefinition_proves_class() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         def f():\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K = B()\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20y = K\n\
         \x20y.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// A read between two definitions sees the earlier one: every
/// definition records, and the winner is picked per read window.
#[test]
fn read_between_redefinitions_proves_earlier() {
    let functions = functions_of_py(
        "class Alias:\n\
         \x20def m(self): pass\n\
         class B:\n\
         \x20def m(self): pass\n\
         K = Alias()\n\
         def f(cm):\n\
         \x20class K:\n\
         \x20\x20def m(self): pass\n\
         \x20K.m()\n\
         \x20with cm:\n\
         \x20\x20class K:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20K.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.K".to_string()]
    );
}

/// With-body classes die at the body's end, but a straight class
/// after them dominates later reads.
#[test]
fn class_after_with_classes_proves() {
    let functions = functions_of_py(
        "def f(cm):\n\
         \x20with cm:\n\
         \x20\x20class C:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20with cm:\n\
         \x20\x20class C:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20class C:\n\
         \x20\x20def m(self): pass\n\
         \x20C.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.f.<locals>.C".to_string()]
    );
}

/// Constructions resolve through the site the same way: a straight
/// class past the kill dominates a kill-blocked name.
#[test]
fn construction_after_with_class_proves() {
    let functions = functions_of_py(
        "def f(cm):\n\
         \x20with cm:\n\
         \x20\x20class C:\n\
         \x20\x20\x20def m(self): pass\n\
         \x20class C:\n\
         \x20\x20def __init__(self, v): pass\n\
         \x20C(10)\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "__init__"),
        vec!["test.f.<locals>.C".to_string()]
    );
}

/// A `NamedTuple`'s bare annotations declare fields the instance
/// always carries, so they prove where a plain class's prove nothing.
#[test]
fn namedtuple_bare_annotations_prove() {
    let functions = functions_of_py(
        "from typing import NamedTuple\n\
         class Flags:\n\
         \x20def is_(self): pass\n\
         class Output(NamedTuple):\n\
         \x20flags: Flags\n\
         def f(out: Output):\n\
         \x20return out.flags.is_()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "is_"),
        vec!["test.Flags".to_string()]
    );
}

/// A call through a parameter annotated with a non-class alias
/// proves nothing to construct: only a recorded class files the
/// fallback edge.
#[test]
fn alias_annotated_factory_proves_nothing() {
    let functions = functions_of_py(
        "from ._types import ParseFloat\n\
         def make(parse_float: ParseFloat):\n\
         \x20def safe(s: str):\n\
         \x20\x20return parse_float(s)\n\
         \x20return safe\n",
    );
    assert!(tagged(calls_of(&functions, "safe"), "__init__").is_empty());
}

/// A dataclass's bare annotations declare fields the synthesized
/// initializer always sets, so they prove the way `NamedTuple`
/// fields do — in any decorator spelling.
#[test]
fn dataclass_bare_annotations_prove() {
    let functions = functions_of_py(
        "import dataclasses\n\
         class Flags:\n\
         \x20def is_(self, key): pass\n\
         @dataclasses.dataclass(slots=True, frozen=True)\n\
         class Out:\n\
         \x20flags: Flags\n\
         def f(out: Out):\n\
         \x20return out.flags.is_('k')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "is_"),
        vec!["test.Flags".to_string()]
    );
}

/// An explicit `__init__` wins over the synthesized one, so a
/// dataclass that defines one proves nothing through its bare
/// annotations.
#[test]
fn dataclass_explicit_init_proves_nothing() {
    let functions = functions_of_py(
        "import dataclasses\n\
         class Flags:\n\
         \x20def is_(self): pass\n\
         @dataclasses.dataclass\n\
         class Out:\n\
         \x20flags: Flags\n\
         \x20def __init__(self):\n\
         \x20\x20pass\n\
         def f(out: Out):\n\
         \x20return out.flags.is_()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "is_").is_empty());
}

/// `import os` binds the head to the top module: a plain call through
/// it files the module as owner.
#[test]
fn import_binds_head_to_top_module() {
    let functions = functions_of_py(
        "import os\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "listdir"),
        vec!["os".to_string()]
    );
}

/// `import os.path` still binds `os` to the TOP package: `os.listdir`
/// lives on `os`, never on `os.path`.
#[test]
fn import_dotted_binds_head_only() {
    let functions = functions_of_py(
        "import os.path\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "listdir"),
        vec!["os".to_string()]
    );
}

/// An alias really is the submodule it spells.
#[test]
fn import_alias_binds_submodule() {
    let functions = functions_of_py(
        "import os.path as p\n\
         def f():\n\
         \x20return p.join('a')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "join"),
        vec!["os.path".to_string()]
    );
}

/// A from-import binds its leaf to the dotted source.
#[test]
fn from_import_binds_leaf() {
    let functions = functions_of_py(
        "from m import helper\n\
         def f():\n\
         \x20return helper.run()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "run"),
        vec!["m.helper".to_string()]
    );
}

/// A from-import never binds its module: `m` stays unbound here, so
/// the call proves nothing.
#[test]
fn from_import_does_not_bind_module() {
    let functions = functions_of_py(
        "from m import x\n\
         def f():\n\
         \x20return m.other()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "other").is_empty());
}

/// ...and where the file defines `m` itself, the import leaves it
/// alone: the class still owns the call.
#[test]
fn from_import_leaves_module_binding_alone() {
    let functions = functions_of_py(
        "class m:\n\
         \x20def other(self): pass\n\
         from m import x\n\
         def f():\n\
         \x20return m.other()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "other"),
        vec!["test.m".to_string()]
    );
}

/// A later import overwrites: `x = 1` does not stick.
#[test]
fn import_after_value_rebinds() {
    let functions = functions_of_py(
        "x = 1\n\
         from m import x\n\
         def f():\n\
         \x20return x.run()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "run"),
        vec!["m.x".to_string()]
    );
}

/// Two plain imports bind the same object, not a conflict.
#[test]
fn double_import_stays_bound() {
    let functions = functions_of_py(
        "import os\n\
         import os.path\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "listdir"),
        vec!["os".to_string()]
    );
}

/// Relative imports bind nothing without package context.
#[test]
fn relative_import_poisons() {
    let functions = functions_of_py(
        "from . import x\n\
         def f():\n\
         \x20return x.run()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "run").is_empty());
    let functions = functions_of_py(
        "from .m import x\n\
         def f():\n\
         \x20return x.run()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "run").is_empty());
}

/// `from __future__` names compiler flags, never modules.
#[test]
fn future_import_binds_nothing() {
    let functions = functions_of_py(
        "from __future__ import annotations\n\
         def f():\n\
         \x20return annotations.x()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "x").is_empty());
}

/// A later import revives after a star: the star wipes, the import
/// rebinds.
#[test]
fn import_revives_after_star() {
    let functions = functions_of_py(
        "from m import *\n\
         import os\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "listdir"),
        vec!["os".to_string()]
    );
}

/// A value write after the import wins: the module is gone.
#[test]
fn rebind_after_import_poisons() {
    let functions = functions_of_py(
        "import os\n\
         os = 1\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "listdir").is_empty());
}

/// Every item of a multi-name import binds.
#[test]
fn multi_name_imports_bind() {
    let functions = functions_of_py(
        "import a.b, c.d as e\n\
         def f():\n\
         \x20return e.x()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "x"),
        vec!["c.d".to_string()]
    );
}

/// Parenthesized from-lists bind every item.
#[test]
fn parenthesized_from_import_binds() {
    let functions = functions_of_py(
        "from m import (x, z)\n\
         def f():\n\
         \x20return x.run()\n\
         def g():\n\
         \x20return z.run()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "run"),
        vec!["m.x".to_string()]
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "run"),
        vec!["m.z".to_string()]
    );
}

/// A function-level from-import poisons only its leaf: the outer
/// module binding of `m` survives for reads after it.
#[test]
fn function_from_import_leaves_outer_module_binding() {
    let functions = functions_of_py(
        "import m\n\
         def f():\n\
         \x20    from m import y\n\
         \x20    return m.other()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "other"),
        vec!["m".to_string()]
    );
}

/// Flagship: `import os.path` spells the submodule, so `os.path.join`
/// files `os.path` as owner.
#[test]
fn import_spelled_submodule_resolves() {
    let functions = functions_of_py(
        "import os.path\n\
         def f():\n\
         \x20return os.path.join('a')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "join"),
        vec!["os.path".to_string()]
    );
}

/// Flagship negative: `import os` alone never spells `os.path`, so the
/// call stays unknown — even though it would resolve at runtime.
#[test]
fn import_unspelled_submodule_stays_unknown() {
    let functions = functions_of_py(
        "import os\n\
         def f():\n\
         \x20return os.path.join('a')\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "join").is_empty());
}

/// A member off a proven module head files the head: the import proves
/// the RECEIVER (`a` is module `a`), and member existence rides the
/// same attribute-grace classes get — `c: C; c.m()` never checks `m`
/// either. Only dotted RECEIVER steps need spelled submodules.
#[test]
fn import_head_member_files_head() {
    let functions = functions_of_py(
        "import a.b\n\
         def f():\n\
         \x20return a.d()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "d"),
        vec!["a".to_string()]
    );
}

/// From-grace appends the rest segment: `x.y.z()` files `m.x.y`, not
/// `m.x`.
#[test]
fn from_dotted_appends_rest() {
    let functions = functions_of_py(
        "from m import x\n\
         def f():\n\
         \x20return x.y.z()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "z"),
        vec!["m.x.y".to_string()]
    );
}

/// The attribute path strips too: `self.h = os` files `os`, never a
/// `module:`-prefixed owner.
#[test]
fn attr_alias_through_module_strips() {
    let functions = functions_of_py(
        "import os\n\
         class C:\n\
         \x20    def __init__(self):\n\
         \x20        self.h = os\n\
         \x20    def g(self):\n\
         \x20        return self.h.join('a')\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "g"), "join"),
        vec!["os".to_string()]
    );
}

/// Three-segment receivers stay unknown: one step only.
#[test]
fn three_segment_receiver_stays_unknown() {
    let functions = functions_of_py(
        "import a.b\n\
         def f():\n\
         \x20return a.b.c.d()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "d").is_empty());
}

/// An attribute-RHS alias proves nothing: `p = os.path` carries no
/// binding the imports spelled.
#[test]
fn attr_rhs_alias_stays_unknown() {
    let functions = functions_of_py(
        "import os\n\
         p = os.path\n\
         def f():\n\
         \x20return p.join('a')\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "join").is_empty());
}

/// A from-imported plain call keeps its plain edge.
#[test]
fn from_func_plain_call_unchanged() {
    let functions = functions_of_py(
        "from m import func\n\
         def f():\n\
         \x20return func()\n",
    );
    assert!(has_plain(calls_of(&functions, "f"), "func"));
}

/// A from-alias binds its leaf to the dotted source through the alias
/// spelling.
#[test]
fn from_alias_binds_leaf() {
    let functions = functions_of_py(
        "from m import x as y\n\
         def f():\n\
         \x20return y.run()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "run"),
        vec!["m.x".to_string()]
    );
}

/// A `del` after the import unbinds: the module is gone.
#[test]
fn del_after_import_poisons() {
    let functions = functions_of_py(
        "import os\n\
         del os\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "listdir").is_empty());
}

/// A `global` write inside a function rebinds the module name at
/// runtime, so no site trusts the import binding.
#[test]
fn global_write_after_import_poisons() {
    let functions = functions_of_py(
        "import os\n\
         def g():\n\
         \x20    global os\n\
         \x20    os = 1\n\
         def f():\n\
         \x20return os.listdir('.')\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "listdir").is_empty());
}

/// File-scope call homes: the helper below returns function calls,
/// dispatch rows, and unresolved edges for one source snippet.
type FileScopeSites = (
    Vec<(String, Vec<CallEdge>)>,
    Vec<semcode::DispatchSite>,
    Vec<semcode::UnresolvedEdge>,
);

fn sites_of_py(source: &str) -> FileScopeSites {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    let out = analyzer
        .analyze_source_with_metadata(source, Path::new("test.py"), "testhash", None)
        .unwrap();
    let functions = out
        .functions
        .into_iter()
        .map(|f| (f.name, f.calls.unwrap_or_default()))
        .collect();
    (functions, out.dispatch_sites, out.unresolved_edges)
}

/// A bare call outside any function files a `module_bare` row:
/// module top level, `__main__` guard body, and class suite are one
/// rule: each shape below files exactly one row.
#[test]
fn file_scope_bare_calls_file_module_bare_rows() {
    for (source, member, receiver, byte, line) in [
        ("def main():\n\x20   pass\nmain()\n", "main", "test", 21, 3),
        (
            "def main():\n\x20   pass\nif __name__ == \"__main__\":\n\x20   main()\n",
            "main",
            "test",
            52,
            4,
        ),
        (
            "def helper():\n\x20   pass\nclass K:\n\x20   x = helper()\n",
            "helper",
            "test",
            40,
            4,
        ),
    ] {
        let (functions, dispatch, unresolved) = sites_of_py(source);
        assert!(
            functions.iter().all(|(_, calls)| calls.is_empty()),
            "no function edge in {source:?}"
        );
        assert_eq!(dispatch.len(), 1, "one row in {source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].caller_name, "", "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_expr.as_deref(),
            Some(member),
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some(receiver),
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(
            dispatch[0].kind,
            semcode::DispatchKind::ModuleBare,
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].line, line, "{source:?}: {dispatch:?}");
        assert!(unresolved.is_empty(), "no unresolved row in {source:?}");
    }
}

/// A module member call homes at the empty caller. The stored
/// receiver spelling is deliberately not pinned here (F1 leak).
#[test]
fn file_scope_member_call_homes_empty_caller() {
    let (_, dispatch, _) = sites_of_py("import helper\nhelper.run()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "run", "{dispatch:?}");
    assert_eq!(dispatch[0].caller_name, "", "{dispatch:?}");
}

/// Shadowed file-scope receivers keep the module spelling: where
/// the file-scope rule fails, `module:` stays and no lookup joins.
#[test]
fn file_scope_shadowed_receivers_keep_module_spelling() {
    for source in [
        "import helper\n[helper.run() for helper in hooks]\n",
        "import helper\nf = lambda helper: helper.run()\n",
        "import helper\nclass K:\n\x20   helper = make()\n\x20   x = helper.run()\n",
        "helper.run()\nimport helper\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some("module:helper"),
            "{source:?}: {dispatch:?}"
        );
    }
}

/// Rebinding shapes already read untyped: the row stays, the
/// receiver does not.
#[test]
fn file_scope_rebinding_shapes_leave_receiver_untyped() {
    for source in [
        "import helper\nhelper.run()\nhelper = 3\n",
        "import helper\nhelper.run()\ndef helper():\n\x20   pass\n",
        "import helper\ndef f():\n\x20   global helper\n\x20   helper = 3\nhelper.run()\n",
        "import helper\nif x:\n\x20   import helper\nhelper.run()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].receiver_type, None, "{source:?}: {dispatch:?}");
    }
}

/// A conditional duplicate import proves nothing either: both
/// copies sit inside try/except, and the module map poisons
/// conditional imports, so the receiver stays untyped. Split out
/// of the rebinding table so the counting rule has its own
/// control.
#[test]
fn file_scope_conditional_duplicate_import_stays_untyped() {
    let (_, dispatch, _) = sites_of_py(
        "try:\n\x20   import helper\nexcept ImportError:\n\x20   import helper\nhelper.run()\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].receiver_type, None, "{dispatch:?}");
}

/// Unshadowed lambda, comprehension, and class-base receivers
/// strip: S5 proves the import, so the `module:` prefix goes. The
/// class case is a base expression, which runs at module scope.
/// Each shape below strips to the proved path.
#[test]
fn file_scope_unshadowed_sites_strip_module() {
    for source in [
        "import helper\nf = lambda: helper.run()\n",
        "import helper\n[helper.run() for x in hooks]\n",
        "import helper\nclass K(helper.run()):\n\x20   pass\n",
        "import helper\nhelper.run()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some("helper"),
            "{source:?}: {dispatch:?}"
        );
    }
}

/// The four file-scope row shapes, pinned exactly. A
/// same-file def files under the module, a same-file class files
/// `__init__` under the class, a from-import files the leaf under
/// the source, and a plain import called bare files nothing (a
/// module object is never callable).
#[test]
fn file_scope_row_shapes() {
    for (source, member, receiver) in [
        ("def main():\n\x20   pass\nmain()\n", "main", "test"),
        ("class K:\n\x20   pass\nK()\n", "__init__", "test.K"),
        ("from helpermod import run\nrun()\n", "run", "helpermod"),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some(receiver),
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(
            dispatch[0].kind,
            semcode::DispatchKind::ModuleBare,
            "{source:?}: {dispatch:?}"
        );
    }
    let (_, dispatch, _) = sites_of_py("import helpermod\nhelpermod()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// A proved class alias files the `__init__` row the direct
/// call would file. The alias freezes the value at the assignment,
/// so the target resolves at the assignment's byte.
#[test]
fn file_scope_class_alias_files_init_row() {
    let (_, dispatch, _) = sites_of_py("class Widget:\n\x20   pass\nOther = Widget\nOther()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "__init__", "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("test.Widget"),
        "{dispatch:?}"
    );
    assert_eq!(
        dispatch[0].kind,
        semcode::DispatchKind::ModuleBare,
        "{dispatch:?}"
    );
}

/// Repeated imports of one module with the same target
/// count once when an unconditional copy precedes the call;
/// defined names count every write, so a repeat shadows. Star and
/// relative paths never merge.
#[test]
fn file_scope_repeated_imports_merge() {
    let (_, dispatch, _) = sites_of_py("import helper\nimport helper\nhelper.run()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("helper"),
        "{dispatch:?}"
    );
    for (source, member, receiver, byte) in [
        ("from m import f\nfrom m import f\nf()\n", "f", "m", 32),
        (
            "from m import f\nif x:\n    from m import f\nf()\n",
            "f",
            "m",
            42,
        ),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some(receiver),
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(
            dispatch[0].kind,
            semcode::DispatchKind::ModuleBare,
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
    for source in [
        "def f():\n\x20   pass\ndef f():\n\x20   pass\nf()\n",
        "class C:\n\x20   pass\nclass C:\n\x20   pass\nC()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// Function-to-function aliases stay silent: aliasing across
/// functions belongs to a later unit, and a bare row under the
/// alias spelling would be a false edge. Alias cycles fail closed the same way. An imported alias
/// stays as-written-only — silent at file scope, where no edge
/// can carry the alias spelling.
#[test]
fn file_scope_def_alias_and_cycles_stay_silent() {
    for source in [
        "def f():\n\x20   pass\ng = f\ng()\n",
        "Alias = B\nB = Alias\nAlias()\n",
        "R = helper.run\ngo = R\ngo()\n",
        "from m import f\nAlias = f\nAlias()\n",
        "import helper\nH = helper\nH()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// A `:=` in a def/class/decorator header writes the
/// module, so it fails the head; plain uses in headers prove
/// nothing and leave rows alone.
#[test]
fn file_scope_header_writes_poison() {
    for source in [
        "def f():\n\x20   pass\ndef g(x=(f := 1)):\n\x20   pass\nf()\n",
        "def f():\n\x20   pass\n@deco((f := 1))\ndef g():\n\x20   pass\nf()\n",
        "def f():\n\x20   pass\nclass K((f := 1)):\n\x20   pass\nf()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\ndef g(x=f):\n\x20   pass\nf()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "f", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 39, "{dispatch:?}");
    let (_, dispatch, _) =
        sites_of_py("import helper\nclass K(helper.run(), x=helper):\n\x20   pass\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("helper"),
        "{dispatch:?}"
    );
}

/// A class type parameter shadows the suite (its bound is
/// still only read); it binds nothing at module scope.
#[test]
fn file_scope_suite_type_params_shadow() {
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\nclass C[f]:\n\x20   f()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\nclass C[f]:\n\x20   pass\nf()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "f", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 39, "{dispatch:?}");
}

/// Match captures bind (conditionally, so they fail the
/// head); the guard holds no captures and a def nested in a match
/// body still poisons through the generic descent.
#[test]
fn file_scope_match_captures_shadow() {
    for source in [
        "def helper():\n\x20   pass\nmatch x:\n\x20   case Point(x=helper):\n\x20       pass\nhelper()\n",
        "def helper():\n\x20   pass\nmatch x:\n\x20   case 1:\n\x20       def helper():\n\x20           pass\nhelper()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    let (_, dispatch, _) = sites_of_py(
        "def helper():\n\x20   pass\nmatch x:\n\x20   case _ if helper:\n\x20       pass\nhelper()\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "helper", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 67, "{dispatch:?}");
}

/// A walrus in a match guard binds: the guard is walked by the
/// generic descent, so the rebound head ships no dispatch row.
#[test]
fn file_scope_match_guard_walrus_binds() {
    for source in [
        "def helper():\n\x20   pass\nmatch x:\n\x20   case _ if (helper := other):\n\x20       pass\nhelper()\n",
        "def helper():\n\x20   pass\nmatch x:\n\x20   case _ if helper := other:\n\x20       pass\nhelper()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

fn expect_calls(source: &str, caller: &str, expected: &[CallEdge]) {
    let functions = functions_of_py(source);
    assert_eq!(calls_of(&functions, caller), expected, "{source:?}");
}

const INSTANCE_CALL_FIX: &str = "class Widget:\n\
    \x20   def __init__(self):\n\
    \x20       pass\n\
    \x20   def m(self):\n\
    \x20       pass\n";

fn fixture_e(body: &str) -> String {
    let indented: Vec<String> = body.lines().map(|l| format!("        {l}")).collect();
    format!(
        "class E:\n    def __init__(self):\n        pass\n    def m(self):\n        pass\n    @classmethod\n    def k(cls):\n{}\n",
        indented.join("\n")
    )
}

fn fixture_e_c1(body: &str) -> String {
    [INSTANCE_CALL_FIX, &fixture_e(body)].concat()
}

fn init(owner: &str) -> CallEdge {
    CallEdge::Tagged {
        call: "__init__".to_string(),
        owner: owner.to_string(),
    }
}

fn plain(name: &str) -> CallEdge {
    CallEdge::Plain(name.to_string())
}

fn recv(member: &str, owner: &str) -> CallEdge {
    CallEdge::Tagged {
        call: member.to_string(),
        owner: owner.to_string(),
    }
}

/// Instance-call must-drops: calling an instance — directly, through a copy,
/// through a rebinding, or after a post-`def` class — files no
/// `__init__` edge. The resolver reports where its answer came from;
/// the call head keeps the edge only for class-originated values.
#[test]
fn closure_instance_use_files_no_init() {
    for (source, caller, expected) in [
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    def g():\n        x()\n"].concat(),
            "g", vec![plain("x")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    class Q:\n        def g(self):\n            x()\n"].concat(),
            "g", vec![plain("x")]),
        ("def f():\n    class K:\n        def __init__(self):\n            pass\n    x = K()\n    def g():\n        x()\n".to_string(),
            "g", vec![plain("x")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    y = x\n    def g():\n        y()\n"].concat(),
            "g", vec![plain("y")]),
        ("def f():\n    class K:\n        def __init__(self):\n            pass\n    K = K()\n    def g():\n        K()\n".to_string(),
            "g", vec![plain("K")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget\n    def g():\n        x()\n    x = Widget()\n"].concat(),
            "g", vec![plain("x")]),
        ([INSTANCE_CALL_FIX, "def f():\n    K = Widget()\n    def g():\n        K()\n    class K:\n        def __init__(self):\n            pass\n"].concat(),
            "g", vec![plain("K")]),
        ("class Widget:\n    def __init__(self):\n        pass\n    def m(self):\n        y = self\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y")]),
        ([INSTANCE_CALL_FIX, "def f(x: Widget):\n    y = x\n    def g():\n        y()\n"].concat(),
            "g", vec![plain("y")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    class x:\n        pass\n    x = Widget()\n    def g():\n        x()\n"].concat(),
            "g", vec![plain("x")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    x = Widget()\n    def g():\n        x()\n"].concat(),
            "g", vec![plain("x")]),
        ("class Widget:\n    def __init__(self):\n        pass\n    @classmethod\n    def k(cls):\n        y = cls\n        y = Widget()\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y")]),
        (fixture_e("y = E()\nclass y:\n    pass\ny = E()\ndef g():\n    y()"),
            "g", vec![plain("y")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    def h():\n        y = x\n        def g():\n            y()\n"].concat(),
            "g", vec![plain("y")]),
        // Kill control, green before instance-call drops: a conditional rewrite kills
        // the name — `y = K` proves nothing anyway, because a bare alias
        // is unproven — so no type answers and nothing constructs. (The
        // mid-body `g()` pair two cases below is the real mixed vote:
        // any known instance drops the class verdict.)
        ("def f():\n    class K:\n        def __init__(self):\n            pass\n    y = K\n    if c:\n        y = K()\n    def g():\n        y()\n".to_string(),
            "g", vec![plain("y")]),
        ([INSTANCE_CALL_FIX, "def f(a, x: Widget):\n    y = x\n    def g():\n        y()\n"].concat(),
            "g", vec![plain("y")]),
        (fixture_e("y = E()\ndef g():\n    y()\ng()\ny = cls"),
            "g", vec![plain("y")]),
        (fixture_e("y = cls\ndef g():\n    y()\ng()\ny = E()"),
            "g", vec![plain("y")]),
        (fixture_e("y = E()\nif c:\n    y = E()\ny = E()\ndef g():\n    y()"),
            "g", vec![plain("y")]),
        ("def f():\n    x = 1\n    class x:\n        pass\n    x = 2\n    def g():\n        x()\n".to_string(),
            "g", vec![plain("x")]),
        (fixture_e("y = cls\ndef g():\n    y()\nclass y:\n    pass\ng()\ny = cls"),
            "g", vec![plain("y")]),
        (fixture_e("y = cls\ndef g():\n    y()\nclass y:\n    pass\nuse(g)\ny = cls"),
            "g", vec![plain("y")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    def g():\n        x.m()\n    class x:\n        pass\n    g()\n    x = Widget()\n"].concat(),
            "g", vec![]),
    ] {
        expect_calls(&source, caller, &expected);
    }
}

/// Instance-call keeps: class-originated values still construct, in closures
/// as in straight lines — including `cls` under any spelling, the
/// escaped post-`def` class, and the last write winning the rebind
/// pair. A method read off an instance keeps its receiver.
#[test]
fn closure_class_use_keeps_init() {
    for (source, caller, expected) in [
        ([INSTANCE_CALL_FIX, "def f():\n    K = Widget()\n    class K:\n        def __init__(self):\n            pass\n    def g():\n        K()\n"].concat(),
            "g", vec![plain("K"), init("test.f.<locals>.K")]),
        (fixture_e("y = cls\ndef g():\n    y()"),
            "g", vec![plain("y"), init("test.E")]),
        ([INSTANCE_CALL_FIX, "def f():\n    K = Widget()\n    def g():\n        K()\n    class K:\n        def __init__(self):\n            pass\n    return g\n"].concat(),
            "g", vec![plain("K"), init("test.f.<locals>.K")]),
        (fixture_e_c1("y = Widget()\ny = cls\ndef g():\n    y()"),
            "g", vec![plain("y"), init("test.E")]),
        ("class E:\n    def __init__(self):\n        pass\n    def m(self):\n        pass\n    @classmethod\n    def k(klass):\n        y = klass\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y"), init("test.E")]),
        ("class E:\n    def __init__(self):\n        pass\n    def m(self):\n        pass\n    @classmethod\n    def k(self):\n        y = self\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y"), init("test.E")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    def g():\n        x.m()\n"].concat(),
            "g", vec![recv("m", "test.Widget")]),
        ("class Widget:\n    def __init__(self):\n        pass\n    @classmethod\n    def k(cls):\n        y = Widget()\n        y = cls\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y"), init("test.Widget")]),
        ("def f():\n    class K:\n        def __init__(self):\n            pass\n    K = K()\n    class K:\n        def __init__(self):\n            pass\n    y = K\n    def g():\n        y()\n".to_string(),
            "g", vec![plain("y"), init("test.f.<locals>.K")]),
        (fixture_e("y = E()\ndef g():\n    y.m()\ng()\ny = cls"),
            "g", vec![recv("m", "test.E")]),
        ("class M(type):\n    def m(self):\n        y = self\n        def g():\n            y()\n".to_string(),
            "g", vec![plain("y")]),
    ] {
        expect_calls(&source, caller, &expected);
    }
}

/// Instance-call moves: the delete corrects owners and receivers the skip had
/// frozen at a same-name class — every write is recorded now, so the
/// last write's type answers.
#[test]
fn closure_skip_delete_moves_owners() {
    for (source, caller, expected) in [
        (fixture_e("y = cls\ndef g():\n    y()\nclass y:\n    pass\ny = cls\nreturn g"),
            "g", vec![plain("y"), init("test.E")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    def g():\n        x.m()\n    class x:\n        pass\n    x = Widget()\n    return g\n"].concat(),
            "g", vec![recv("m", "test.Widget")]),
        (fixture_e("y = cls\ndef g():\n    y.m()\nclass y:\n    pass\ny = cls\nreturn g"),
            "g", vec![recv("m", "test.E")]),
        (fixture_e("y = cls\nclass y:\n    pass\ny = cls\ndef g():\n    y()"),
            "g", vec![plain("y"), init("test.E")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    class x:\n        pass\n    x = Widget()\n    x.m()\n"].concat(),
            "f", vec![plain("Widget"), init("test.Widget"), recv("m", "test.Widget")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    class x:\n        pass\n    x = Widget()\n    def g():\n        x.m()\n"].concat(),
            "g", vec![recv("m", "test.Widget")]),
        (fixture_e("y = cls\nclass y:\n    pass\ny = E()\ny.m()"),
            "k", vec![plain("E"), init("test.E"), recv("m", "test.E")]),
        (fixture_e("y = cls\nclass y:\n    pass\ny = E()\ndef g():\n    y.m()"),
            "g", vec![recv("m", "test.E")]),
        (fixture_e("y = cls\ndef g():\n    y.m()\ng()\ny = E()"),
            "g", vec![recv("m", "test.E")]),
        (fixture_e("y = cls\nclass y:\n    pass\ny = E()\ndef g():\n    y()"),
            "g", vec![plain("y")]),
    ] {
        expect_calls(&source, caller, &expected);
    }
}

/// Instance-call gains: a same-type rewrite the skip used to drop now lets
/// the final unconditional write through — the closure can see the
/// last write.
#[test]
fn closure_skip_delete_gains_rows() {
    for (source, caller, expected) in [
        (fixture_e("y = cls\nif c:\n    y = cls\ny = cls\ndef g():\n    y()"),
            "g", vec![plain("y"), init("test.E")]),
        ([INSTANCE_CALL_FIX, "def f():\n    x = Widget()\n    for i in q:\n        x = Widget()\n    x = Widget()\n    def g():\n        x.m()\n"].concat(),
            "g", vec![recv("m", "test.Widget")]),
    ] {
        expect_calls(&source, caller, &expected);
    }
}

/// Destructured `del` and `as` targets bind by position;
/// attribute and subscript writes are uses and leave rows alone.
#[test]
fn file_scope_destructured_targets_bind() {
    for source in [
        "def f():\n\x20   pass\ndel f, other\nf()\n",
        "def f():\n\x20   pass\nwith c as (f, g):\n\x20   pass\nf()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    for (source, byte) in [
        ("def f():\n\x20   pass\ndel d[f]\nf()\n", 27),
        (
            "def f():\n\x20   pass\nwith c as self.f:\n\x20   pass\nf()\n",
            45,
        ),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, "f", "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
}

/// `type H = ...` rebinds H (the value needs no analysis);
/// any other head only meets uses in the value.
#[test]
fn file_scope_type_aliases_rebind() {
    let (_, dispatch, _) = sites_of_py("def H():\n\x20   pass\ntype H = int\nH()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
    let (_, dispatch, _) = sites_of_py("def H():\n\x20   pass\ntype F = list[H]\nH()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "H", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 35, "{dispatch:?}");
}

/// Lambda parameter targets shadow; reads in defaults do
/// not, and a `:=` in a default still writes outward.
#[test]
fn file_scope_lambda_defaults() {
    for source in [
        "def f():\n\x20   pass\nh = lambda f=f: f()\n",
        "def f():\n\x20   pass\nh = lambda x=(f := 1): x\nf()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    for (source, member, byte) in [
        ("def f():\n\x20   pass\nh = lambda x=f: f()\n", "f", 34),
        ("def g():\n\x20   pass\nh = lambda x=f: g()\n", "g", 34),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
}

/// A decorator expression on an unconditional
/// module-level class evaluates like a base and files its row;
/// def and suite decorators, and conditional ones, stay silent
/// for the rebound check (which owns decorator application).
#[test]
fn file_scope_class_decorator_files() {
    let (_, dispatch, _) =
        sites_of_py("def make():\n\x20   pass\n@make()\nclass K:\n\x20   pass\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "make", "{dispatch:?}");
    assert_eq!(
        dispatch[0].kind,
        semcode::DispatchKind::ModuleBare,
        "{dispatch:?}"
    );
    assert_eq!(dispatch[0].byte_start, 22, "{dispatch:?}");
    for source in [
        "def make():\n\x20   pass\n@make()\ndef f():\n\x20   pass\n",
        "def make():\n\x20   pass\nclass K:\n\x20   @make()\n\x20   def m(self):\n\x20       pass\n",
        "def make():\n\x20   pass\nif x:\n\x20   @make()\n\x20   class K:\n\x20       pass\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// Star and relative imports poison the head even under a
/// compound — but only a headed fixture proves the poisoning: with no
/// prior binding the call stays silent either way. Each headed
/// case below pins its own poison path.
#[test]
fn file_scope_star_and_relative_poison() {
    for source in [
        "def H():\n\x20   pass\nif x:\n\x20   from m import *\nH()\n",
        "def H():\n\x20   pass\ntry:\n\x20   from m import *\nexcept ImportError:\n\x20   pass\nH()\n",
        "def sub():\n\x20   pass\nfrom . import sub\nsub()\n",
        "def go():\n\x20   pass\nfrom .m import f as go\ngo()\n",
        "def H():\n\x20   pass\nfrom m import *\nH()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// A generic alias replaces its name with or without parameters:
/// `type H[T] = ...` rebinds H at module scope, in a compound,
/// and in a class suite alike.
#[test]
fn file_scope_generic_aliases_rebind() {
    for source in [
        "def H():\n\x20   pass\ntype H[T] = list[T]\nH()\n",
        "def H():\n\x20   pass\nif x:\n\x20   type H[T] = list[T]\nH()\n",
        "def H():\n\x20   pass\nclass C:\n\x20   type H[T] = list[T]\n\x20   H()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// Class bases, keywords, and alias values read the type
/// parameters, not the module — while decorators read neither
/// the suite nor the parameters, so a decorator use still files.
#[test]
fn file_scope_header_reads_type_params() {
    for source in [
        "def f():\n\x20   return object\nclass C[f](f()):\n\x20   pass\n",
        "def f():\n\x20   return object\nclass C[f, U: f()]:\n\x20   pass\n",
        "def f():\n\x20   return int\ntype Alias[f] = f()\n",
        "def f():\n\x20   return int\ntype Alias[f, U: f()] = int\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    // A bound reading a name no parameter declares still files.
    for (source, member, byte) in [
        (
            "def g():\n\x20   pass\nclass C[T: g()]:\n\x20   pass\n",
            "g",
            29,
        ),
        ("def g():\n\x20   pass\ntype Alias[T: g()] = int\n", "g", 32),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
    // A comment between `*`/`**` and the name is no name: the
    // parameter still shadows, in classes and aliases alike, so
    // the bound call stays silent.
    for source in [
        "def f():\n\x20   return int\nclass C[\n\x20   * # note\n\x20   f, U: f()\n]:\n\x20   pass\n",
        "def f():\n\x20   return int\nclass C[\n\x20   ** # note\n\x20   f, U: f()\n]:\n\x20   pass\n",
        "def f():\n\x20   return int\ntype Alias[\n\x20   * # note\n\x20   f, U: f()\n] = int\n",
        "def f():\n\x20   return int\ntype Alias[\n\x20   ** # note\n\x20   f, U: f()\n] = int\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    let (_, dispatch, _) = sites_of_py(
        "def f():\n\x20   pass\ndef deco(x):\n\x20   return x\n@deco(f)\nclass C[g]:\n\x20   pass\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "deco", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 45, "{dispatch:?}");
    // A decorator named for a type parameter still reads the
    // module: decorators stand outside the parameter scope.
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\n@f()\nclass C[f]:\n\x20   pass\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "f", "{dispatch:?}");
}

/// Later spellings rebind: the last alias in one statement wins,
/// and a relative rebind under a compound fails the head even
/// where the unconditional copy came first.
#[test]
fn file_scope_import_conflicts() {
    let (_, dispatch, _) = sites_of_py("from p import f as H, g as H\nH()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "g", "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("p"),
        "{dispatch:?}"
    );
    assert_eq!(dispatch[0].byte_start, 29, "{dispatch:?}");
    let (_, dispatch, _) =
        sites_of_py("from p import f as H\nif flag:\n\x20   from .x import g as H\nH()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
    // Python normalizes spellings: a fullwidth second alias still
    // rebinds the head, so the first target must not file.
    let (_, dispatch, _) = sites_of_py("from p import f as H, g as Ｈ\nH()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// A `for` target binds by position like `del` and `as`: plain
/// names and tuples do, attribute and subscript writes are uses
/// and leave the module binding alone.
#[test]
fn file_scope_for_targets_bind() {
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\nfor f in xs:\n\x20   pass\nf()\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
    // A loop over another name leaves the head alone.
    for (source, byte) in [
        (
            "def f():\n\x20   pass\nfor g in xs:\n\x20   pass\nf()\n",
            40,
        ),
        ("def f():\n\x20   pass\n(g := 1)\nf()\n", 27),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, "f", "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].byte_start, byte, "{dispatch:?}");
    }
    for (source, byte) in [
        (
            "def f():\n\x20   pass\nfor f.attr in xs:\n\x20   pass\nf()\n",
            45,
        ),
        (
            "def f():\n\x20   pass\nfor d[f] in xs:\n\x20   pass\nf()\n",
            43,
        ),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, "f", "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
}

/// A decorator on a nested class executes while the module does,
/// so it files where a conditional one stays silent; a comment
/// between the decorator and the class names nothing.
#[test]
fn file_scope_nested_class_decorator() {
    let (_, dispatch, _) = sites_of_py(
        "def make():\n\x20   pass\nclass Outer:\n\x20   @make()\n\x20   class Inner:\n\x20       pass\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "make", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 39, "{dispatch:?}");
    let (_, dispatch, _) = sites_of_py(
        "def make():\n\x20   return lambda k: k\n@make()\n# comment\nclass K:\n\x20   pass\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "make", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 36, "{dispatch:?}");
    let (_, dispatch, _) = sites_of_py(
        "def make():\n\x20   pass\nif x:\n\x20   class Outer:\n\x20       @make()\n\x20       class Inner:\n\x20           pass\n",
    );
    assert!(dispatch.is_empty(), "{dispatch:?}");
    // A decorated outer class still executes at module scope, so a
    // decorator on a class nested in it still files.
    let (_, dispatch, _) = sites_of_py(
        "def make():\n\x20   pass\ndef wrap(c):\n\x20   return c\n@wrap\nclass Outer:\n\x20   @make()\n\x20   class Inner:\n\x20       pass\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "make", "{dispatch:?}");
}

/// Tree-sitter does no NFKC normalization, so a byte-unequal
/// pair with a non-ASCII side could still name one Python name —
/// either direction. Binding comparisons fail such heads closed
/// (`ｆ = 3` rebinds `f`; `K = 0` rebinds the Kelvin sign `\u{212a}`). Uses never
/// rebind, so a non-ASCII use leaves rows alone, and a clean
/// byte-identical proof still files. The price is recall-only: a
/// non-ASCII proof sharing its file with other bindings goes
/// silent too.
#[test]
fn file_scope_nonascii_spellings() {
    for source in [
        "def f():\n\x20   pass\n\u{ff46} = 3\nf()\n",
        "\u{03c0} = 1\ndef f():\n\x20   pass\nf()\n",
        "def \u{212a}():\n\x20   pass\nK = 0\n\u{212a}()\n",
        // A non-ASCII binding in any slot fails the head: walrus,
        // for target, def and class names alike.
        "def f():\n\x20   pass\n(\u{ff46} := 1)\nf()\n",
        "def f():\n\x20   pass\nfor \u{ff46} in []:\n\x20   pass\nf()\n",
        "def \u{ff46}():\n\x20   pass\ndef f():\n\x20   pass\n\u{ff46}()\n",
        "class \u{ff46}:\n\x20   pass\ndef f():\n\x20   pass\nf()\n",
        // A non-ASCII `global` poisons every head: the declared
        // name could normalize onto it.
        "def f():\n\x20   pass\ndef g():\n\x20   global \u{ff46}\n\x20   \u{ff46} = 1\nf()\n",
        // A global inside the head's own def still poisons a
        // non-ASCII head: the ASCII spelling could normalize onto
        // it (`K = None` rebinds the Kelvin-sign function itself).
        "def \u{212a}():\n\x20   global K\n\x20   K = None\n\u{212a}()\n\u{212a}()\n",
        // A conflicting import spelling fails the head even where
        // another item names it exactly: normalization decides
        // which binding wins, so no target is provable.
        "from m import \u{ff46}, g as f\n\u{ff46}()\n",
        "from m import \u{ff46}, f\n\u{ff46}()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
    for (source, member, receiver, byte) in [
        (
            "def f():\n\x20   pass\nx = \u{03c0}\nf()\n",
            "f",
            "test",
            25,
        ),
        (
            "def \u{e9}():\n\x20   pass\n\u{e9}()\n",
            "\u{e9}",
            "test",
            19,
        ),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some(receiver),
            "{source:?}: {dispatch:?}"
        );
        assert_eq!(dispatch[0].byte_start, byte, "{source:?}: {dispatch:?}");
    }
    // A conflicting plain import leaves the receiver unstripped:
    // the spelling may have rebound the name, so no module proof
    // survives.
    for source in [
        "import \u{ff46}, n as f\n\u{ff46}.x()\n",
        "import \u{ff46}, f\n\u{ff46}.x()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, "x", "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].receiver_type.as_deref(),
            Some("module:\u{ff46}"),
            "{source:?}: {dispatch:?}"
        );
    }
}

/// File-scope rows carry their proof kind: construction claims
/// read `file:class`, plain reads their own kind. The lookup tells
/// them apart where spellings collide.
#[test]
fn file_scope_rows_carry_proof_markers() {
    for (source, member, marker) in [
        ("class K:\n\x20   pass\nK()\n", "__init__", "file:class"),
        ("def f():\n\x20   pass\nf()\n", "f", "file:def"),
        ("from m import f\nf()\n", "f", "file:from"),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert_eq!(dispatch.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(dispatch[0].member, member, "{source:?}: {dispatch:?}");
        assert_eq!(
            dispatch[0].target.as_deref(),
            Some(marker),
            "{source:?}: {dispatch:?}"
        );
    }
}

/// A file the parser flags files no file-scope rows: error
/// recovery invents structure anywhere, so no proof stands on it
/// even where the broken statement sits after the call.
#[test]
fn file_scope_parse_error_stays_silent() {
    let (_, dispatch, _) = sites_of_py("def f():\n\x20   pass\nf()\nx = = 3\n");
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// File-scope facts build once per file: thousands of module
/// calls index in well under a minute (the per-call walk was
/// quadratic before the cache).
#[test]
fn file_scope_scales_linearly() {
    let mut source = String::from("def f():\n\x20   pass\n");
    for _ in 0..4000 {
        source.push_str("f()\n");
    }
    let start = std::time::Instant::now();
    let (_, dispatch, _) = sites_of_py(&source);
    assert_eq!(dispatch.len(), 4000);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(60),
        "4000 calls took {:?}",
        start.elapsed()
    );
}

/// Alias chains resolve through the proof, but depth is capped:
/// a chain past 32 fails closed instead of recursing into the
/// stack, while a short chain still proves.
#[test]
fn file_scope_alias_chain_depth_capped() {
    let mut source = String::from("class Widget:\n\x20   pass\nAlias0 = Widget\n");
    for i in 1..10 {
        source.push_str(&format!("Alias{i} = Alias{}\n", i - 1));
    }
    source.push_str("Alias9()\n");
    let (_, dispatch, _) = sites_of_py(&source);
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "__init__", "{dispatch:?}");
    let mut deep = String::from("class Widget:\n\x20   pass\nAlias0 = Widget\n");
    for i in 1..100 {
        deep.push_str(&format!("Alias{i} = Alias{}\n", i - 1));
    }
    deep.push_str("Alias99()\n");
    let (_, dispatch, _) = sites_of_py(&deep);
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// A class suite binds its own namespace — a suite-local
/// write never poisons the module binding it shares a spelling
/// with. (A `:=` in the suite still fails the head.)
#[test]
fn file_scope_suite_locals_dont_poison_module() {
    let (_, dispatch, _) = sites_of_py(
        "def helper():\n\x20   pass\nif x:\n\x20   class K:\n\x20       helper = 1\nhelper()\n",
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "helper", "{dispatch:?}");
    assert_eq!(dispatch[0].byte_start, 61, "{dispatch:?}");
}

/// Every fail-closed guard files nothing. Decorated defs
/// prove nothing about the replacement callable, late or missing
/// bindings prove nothing at the call byte, and nearer scopes —
/// lambda parameters, comprehension targets, class suites — shadow
/// the file-scope name.
#[test]
fn file_scope_guards_stay_silent() {
    for source in [
        "@deco\ndef f():\n\x20   pass\nf()\n",
        "def f():\n\x20   pass\nf = 3\nf()\n",
        "f()\ndef f():\n\x20   pass\n",
        "def f():\n\x20   pass\ndel f\nf()\n",
        "def f():\n\x20   pass\ndef g():\n\x20   global f\nf()\n",
        "def f():\n\x20   pass\nf, g = h(), i()\nf()\n",
        "def f():\n\x20   pass\ng = lambda f: f()\n",
        "def f():\n\x20   pass\n[f() for f in x]\n",
        "from . import sub\nsub()\n",
        "from m import *\nrun()\n",
        "f: int\nf()\n",
        "import helper\nhelper = helper.run\nhelper()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// Calls in def bodies never file `module_bare` rows. Two
/// layers hold this, each independently sufficient: the claim pass
/// skips covered bytes, and the def arm fails closed under any
/// def. Removing either layer alone stays green; only the joint
/// weakening reddens these pins.
#[test]
fn file_scope_def_body_calls_stay_silent() {
    for source in [
        "def main():\n\x20   pass\nif x:\n\x20   def f():\n\x20       main()\n",
        "def main():\n\x20   pass\ndef outer():\n\x20   def f():\n\x20       main()\n",
        "def main():\n\x20   pass\nasync def f():\n\x20   main()\n",
        "def main():\n\x20   pass\ndef f():\n\x20   main()\n",
        "def main():\n\x20   pass\ndef f(x=main()):\n\x20   pass\n",
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        assert!(dispatch.is_empty(), "{source:?}: {dispatch:?}");
    }
}

/// A default-argument call belongs to the def being defined: the
/// edge files on `f`, and no file-scope row appears. `g` is
/// defined so the pin reddens only when both guards go missing
/// together (an unbound head would stay silent anyway).
#[test]
fn file_scope_default_argument_call_belongs_to_def() {
    let (functions, dispatch, _) =
        sites_of_py("def g():\n\x20   pass\ndef f(x=g()):\n\x20   pass\n");
    assert!(has_plain(calls_of(&functions, "f"), "g"));
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// A return-annotation member read belongs to the def: the dispatch
/// row carries the def as caller, and no file-scope row appears.
#[test]
fn file_scope_annotation_read_belongs_to_def() {
    let (_, dispatch, _) = sites_of_py("def f() -> h.T():\n\x20   pass\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].caller_name, "f", "{dispatch:?}");
    assert_eq!(dispatch[0].member, "T", "{dispatch:?}");
}

/// Class aliases prove their class: the fixture reuses one real
/// `__init__` and `m` so the positives cannot pass vacuously.
const ALIAS_FIXTURE: &str = "class Widget:\n\
 \x20   def __init__(self):\n\
 \x20       pass\n\
 \x20   def m(self):\n\
 \x20       pass\n\
 class Gadget:\n\
 \x20   def __init__(self):\n\
 \x20       pass\n\
 \x20   def m(self):\n\
 \x20       pass\n";

fn alias_src(tail: &str) -> String {
    [ALIAS_FIXTURE, tail].concat()
}

/// An unconditional alias files the written call beside the
/// class spelling and its initializer, sorted plain-first.
#[test]
fn alias_call_resolves_through_alias() {
    let functions = functions_of_py(&alias_src(
        "def f():\n\x20   Other = Widget\n\x20   Other()\n",
    ));
    assert_eq!(
        calls_of(&functions, "f"),
        &[
            CallEdge::Plain("Other".to_string()),
            CallEdge::Plain("Widget".to_string()),
            CallEdge::Tagged {
                call: "__init__".to_string(),
                owner: "test.Widget".to_string(),
            },
        ]
    );
}

/// Construction through an alias leaves the receiver untyped: the
/// alias call and the downstream use are pinned separately.
#[test]
fn alias_built_receiver_stays_untyped() {
    let (functions, dispatch, _) = sites_of_py(&alias_src(
        "def f():\n\x20   Other = Widget\n\x20   x = Other()\n\x20   x.m()\n",
    ));
    assert!(has_plain(calls_of(&functions, "f"), "Other"));
    let rows: Vec<_> = dispatch
        .iter()
        .filter(|site| site.member == "m" && site.caller_name == "f")
        .collect();
    assert_eq!(rows.len(), 1, "{dispatch:?}");
    assert_eq!(rows[0].receiver_type, None, "{dispatch:?}");
}

/// A same-file alias does not type the member call either.
#[test]
fn same_file_alias_member_call_stays_untyped() {
    let functions = functions_of_py(&alias_src(
        "def f():\n\x20   Other = Widget\n\x20   Other.m()\n",
    ));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// An imported alias already types the member call through the
/// import binding: the asymmetry with the same-file case is pinned
/// as existing behavior.
#[test]
fn imported_alias_member_call_types_through_import() {
    let functions = functions_of_py(
        "from pkg import Widget\ndef f():\n\x20   Other = Widget\n\x20   Other.m()\n",
    );
    assert_eq!(tagged(calls_of(&functions, "f"), "m"), vec!["pkg.Widget"]);
}

/// Conditional, rebound, and same-value-duplicate bindings all
/// file no initializer edge and leave the receiver untyped. The
/// conditional uses a single write so the case tests
/// conditionality independently of multiple writes; each case
/// drives a use so the untyped row must exist, not merely be
/// absent.
#[test]
fn ambiguous_alias_bindings_prove_nothing() {
    for (label, body) in [
        (
            "conditional",
            "def f(flag):\n\
             \x20   if flag:\n\
             \x20       B = Widget\n\
             \x20   B()\n\
             \x20   b = B()\n\
             \x20   b.m()\n",
        ),
        (
            "rebound",
            "def f():\n\
             \x20   B = Widget\n\
             \x20   B = Gadget\n\
             \x20   B()\n\
             \x20   b = B()\n\
             \x20   b.m()\n",
        ),
        (
            "duplicate",
            "def f():\n\
             \x20   E = Widget\n\
             \x20   E = Widget\n\
             \x20   E()\n\
             \x20   e = E()\n\
             \x20   e.m()\n",
        ),
    ] {
        let (functions, dispatch, _) = sites_of_py(&alias_src(body));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "__init__").is_empty(), "{label}");
        assert!(tagged(calls, "m").is_empty(), "{label}");
        let rows: Vec<_> = dispatch
            .iter()
            .filter(|site| site.member == "m" && site.caller_name == "f")
            .collect();
        assert_eq!(rows.len(), 1, "{label}: {dispatch:?}");
        assert_eq!(rows[0].receiver_type, None, "{label}: {dispatch:?}");
    }
}

/// Positive control: direct construction proves both `__init__`
/// and the member receiver, so the negatives above are meaningful.
#[test]
fn direct_construction_proves_init_and_receiver() {
    let (functions, dispatch, _) =
        sites_of_py(&alias_src("def f():\n\x20   x = Widget()\n\x20   x.m()\n"));
    let calls = calls_of(&functions, "f");
    assert!(!tagged(calls, "__init__").is_empty());
    assert_eq!(tagged(calls, "m"), vec!["test.Widget".to_string()]);
    assert!(
        dispatch.iter().all(|site| site.member != "m"),
        "{dispatch:?}"
    );
}

/// At module scope the alias receiver is untyped. The module
/// alias call files the `__init__` row (see
/// `file_scope_class_alias_files_init_row`).
#[test]
fn module_alias_shapes_match_plain_call_rules() {
    let (_, dispatch, _) = sites_of_py(&alias_src("Other = Widget\nx = Other()\nx.m()\n"));
    let rows: Vec<_> = dispatch.iter().filter(|site| site.member == "m").collect();
    assert_eq!(rows.len(), 1, "{dispatch:?}");
    assert_eq!(rows[0].caller_name, "", "{dispatch:?}");
    assert_eq!(rows[0].receiver_type, None, "{dispatch:?}");
    let (functions, dispatch, unresolved) = sites_of_py(&alias_src("Other = Widget\nOther()\n"));
    assert!(
        functions.iter().all(|(_, calls)| calls.is_empty()),
        "{functions:?}"
    );
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "__init__", "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("test.Widget"),
        "{dispatch:?}"
    );
    assert_eq!(
        dispatch[0].kind,
        semcode::DispatchKind::ModuleBare,
        "{dispatch:?}"
    );
    assert!(unresolved.is_empty(), "{unresolved:?}");
}

const R5D6_FIX: &str = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";

/// Walrus-binding function rows: a walrus in a pruned position binds the
/// enclosing scope, so later reads cannot trust the earlier type.
/// Each case files no `m` tag after the walrus (only the legitimate
/// `__init__` from the `x = Foo()` call itself).
#[test]
fn walrus_hidden_positions_go_silent() {
    for (label, body) in [
        ("comp", "    [g(x := make()) for _ in xs]\n"),
        ("gen", "    g((x := make()) for _ in xs)\n"),
        ("assign-rhs", "    y = (x := make())\n"),
        ("annot-rhs", "    y: Bar = (x := make())\n"),
        ("aug-rhs", "    y = 1\n    y += (x := make())\n"),
        ("def-default", "    def g(y=(x := make())):\n        pass\n"),
        ("class-base", "    class K((x := make())):\n        pass\n"),
        (
            "class-kw",
            "    class K(Base, metaclass=(x := make())):\n        pass\n",
        ),
        ("lambda-default", "    cb = lambda y=(x := make()): y\n"),
    ] {
        let source = [R5D6_FIX, "def f(xs):\n    x = Foo()\n", body, "    x.m()\n"].concat();
        let functions = functions_of_py(&source);
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
        assert_eq!(
            tagged(calls, "__init__"),
            vec!["test.Foo".to_string()],
            "{label}"
        );
    }
    // Eager annotations evaluate where the def runs: a walrus in a
    // nested def's annotation binds the enclosing function.
    let eager = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    def g(a: (x := make()) = None):\n        pass\n    x.m()\n",
    );
    assert!(tagged(calls_of(&eager, "f"), "m").is_empty());
}

/// Walrus-binding subscript stores: a plain subscript target leaves
/// right-hand-side reads alone (stay-green: `d[k] = x.m()` keeps its
/// tag — a separate, older gap silences reads only where the target
/// itself names `x`). A walrus in the target binds at the statement
/// end, so the right-hand side still sees the old value; reads after
/// the statement see unknown. An augmented store evaluates its target
/// first, so its right-hand side sees unknown too.
#[test]
fn walrus_subscript_target_reads_old_then_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let plain = functions_of_py(&format!("{fx}def f():\n    x = Foo()\n    d[k] = x.m()\n"));
    assert_eq!(
        tagged(calls_of(&plain, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let old = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[x := make()] = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&old, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let silent = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[x := make()] = 1\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&silent, "f"), "m").is_empty());
    let aug = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[(x := make())] += x.m()\n"
    ));
    assert!(tagged(calls_of(&aug, "f"), "m").is_empty());
    // A read of the same name later inside the target sees the walrus
    // value, not the old one: tuple and nested-subscript targets go
    // silent, while a read before the walrus keeps its proof.
    let tuple = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[(x := make()), x.m()] = 1\n"
    ));
    assert!(tagged(calls_of(&tuple, "f"), "m").is_empty());
    let nested = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[x := make()][x.m()] = 1\n"
    ));
    assert!(tagged(calls_of(&nested, "f"), "m").is_empty());
    let earlier = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[x.m(), (x := make())] = 1\n"
    ));
    assert_eq!(
        tagged(calls_of(&earlier, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    // Only genuine reads count: a property name, a keyword label, or a
    // shadowed parameter reads nothing, so the right-hand side keeps
    // its proof through them.
    let fx_obj = format!("{fx}class Obj:\n    x = 1\nobj = Obj()\n");
    let attr_name = functions_of_py(&format!(
        "{fx_obj}def f():\n    x = Foo()\n    d[(x := make()), obj.x] = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&attr_name, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let shadowed = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[(x := make()), lambda x: x] = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&shadowed, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let keyworded = functions_of_py(&format!(
        "{fx}def g(q):\n    pass\ndef f():\n    x = Foo()\n    d[(x := make()), g(x=1)] = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&keyworded, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding record order: a right-hand-side walrus records before the
/// target's own binding, so `x = Foo((x := make())); x.m()` keeps its
/// tag on Foo instead of losing it to the walrus marker.
#[test]
fn walrus_call_arg_keeps_target_proof() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo((x := make()))\n    x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding stay-green: reads before the walrus keep their tag, and a
/// walrus inside a nested body leaves the outer name alone.
#[test]
fn walrus_hidden_positions_keep_earlier_and_outer() {
    let before = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f(xs):\n    x = Foo()\n    x.m()\n    [g(x := make()) for _ in xs]\n",
    );
    assert_eq!(
        tagged(calls_of(&before, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let outer = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    def g():\n        y = (x := make())\n    x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&outer, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let outer_lambda = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    cb = lambda: (x := make())\n    x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&outer_lambda, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding module rows: header walruses at module scope poison the
/// module binding, so later functions cannot trust it.
#[test]
fn walrus_module_rows_poison() {
    for (label, stmt) in [
        ("def-default", "def g(y=(x := make())):\n    pass\n"),
        ("def-decorator", "@(x := deco)\ndef g():\n    pass\n"),
        ("class-base", "class K((x := make())):\n    pass\n"),
        (
            "def-default-if",
            "if c:\n    def g(y=(x := make())):\n        pass\n",
        ),
    ] {
        let source = [
            "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef deco(f):\n    return f\nx = Foo()\n",
            stmt,
            "def h():\n    x.m()\n",
        ]
        .concat();
        let functions = functions_of_py(&source);
        let calls = calls_of(&functions, "h");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Walrus-binding loop rows: a header or right-hand-side walrus under a loop
/// kills reads after it.
#[test]
fn walrus_loop_rows_kill() {
    for (label, body) in [
        ("assign-rhs", "        y = (x := make())\n"),
        (
            "def-default",
            "        def g(y=(x := make())):\n            pass\n",
        ),
        (
            "class-base",
            "        class K((x := make())):\n            pass\n",
        ),
    ] {
        let source = [
            "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f(q):\n    x = Foo()\n    for i in q:\n",
            body,
            "    x.m()\n",
        ]
        .concat();
        let functions = functions_of_py(&source);
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Walrus-binding module lambdas: a walrus under a lambda body never runs at
/// module load, so the module binding stands — both for a bare lambda
/// expression statement and for one assigned to a name. A walrus in
/// the assigned value itself does bind: the module row goes silent.
#[test]
fn walrus_module_lambda_keeps_outer() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let assigned = functions_of_py(&format!(
        "{fx}x = Foo()\ncb = lambda: (x := make())\ndef f():\n    x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&assigned, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let bare = functions_of_py(&format!(
        "{fx}x = Foo()\nlambda: (x := make())\ndef f():\n    x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&bare, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let value = functions_of_py(&format!(
        "{fx}x = Foo()\ncb = (x := make())\ndef f():\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&value, "f"), "m").is_empty());
}

/// Walrus-binding chained assignment: the inner target's walrus binds when the
/// inner store runs, after the value reads. Reads after the statement
/// see the write; a same-name read later in the chain sees the walrus
/// value, so both halves go silent there — the value's loss is the
/// safe-side cost, since no one stamp serves a later target read and
/// an earlier value read together.
#[test]
fn walrus_chained_assignment_reads_old() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\n    def n(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n    def n(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    y = d[x := make()] = x.m()\n    x.n()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    assert!(tagged(calls_of(&functions, "f"), "n").is_empty());
    // A read of the same name later inside the nested target sees the
    // walrus value: the nested store stamps at the walrus end, so both
    // halves go silent — the value's loss is the safe-side cost, since
    // no one stamp serves a later target read and an earlier value read
    // together.
    let later = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    y = d[(x := make()), x.m()] = x.m()\n",
    );
    assert!(tagged(calls_of(&later, "f"), "m").is_empty());
}

/// Walrus-binding a walrus in the chained value stamps at its own end: the
/// value read before it keeps the old value. The remap is keyed by
/// the original byte and name together.
#[test]
fn walrus_chained_value_walrus_reads_old() {
    let value = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    y = d[(x := make())] = (x.m(), (x := make()))\n",
    );
    assert_eq!(
        tagged(calls_of(&value, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding attribute objects: a walrus in the attribute's object binds
/// when the target evaluates, after the right-hand side. The
/// statement-end stamp stays invisible to the right-hand side's own
/// reads and kills later ones — including through a subscript.
#[test]
fn walrus_attribute_object_binds_at_end() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let old = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    (x := make()).attr = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&old, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    let silent = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    (x := make()).attr = 1\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&silent, "f"), "m").is_empty());
    let nested = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[(x := make())].attr = 1\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&nested, "f"), "m").is_empty());
}

/// Walrus-binding class headers: the bases run before the class binds, so a
/// walrus for any other name poisons the module row, while a
/// same-name walrus dies with the bind — the class table answers.
/// Decorated and nested classes behave the same way.
#[test]
fn walrus_class_header_samename_keeps_class() {
    let same = functions_of_py(
        "def make():\n    return 1\nclass X((X := make())):\n    pass\ndef f():\n    X()\n",
    );
    assert_eq!(
        tagged(calls_of(&same, "f"), "__init__"),
        vec!["test.X".to_string()]
    );
    let decorated = functions_of_py(
        "def dec(c):\n    return c\ndef make():\n    return 1\n@dec\nclass X((X := make())):\n    pass\ndef f():\n    X()\n",
    );
    assert_eq!(
        tagged(calls_of(&decorated, "f"), "__init__"),
        vec!["test.X".to_string()]
    );
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let nested = functions_of_py(&format!(
        "{fx}def g():\n    class X((X := make())):\n        pass\n    return X()\n"
    ));
    assert_eq!(
        tagged(calls_of(&nested, "g"), "__init__"),
        vec!["test.g.<locals>.X".to_string()]
    );
    let other = functions_of_py(&format!(
        "{fx}class X((Z := make())):\n    pass\ndef f():\n    Z.m()\n"
    ));
    assert!(tagged(calls_of(&other, "f"), "m").is_empty());
    // A conditional class rebinds where it runs: the same-name rule
    // holds there too, and the conditional definition stays visible.
    let conditional = functions_of_py(
        "def make():\n    return 1\nif c:\n    class X((X := make())):\n        pass\ndef f():\n    X()\n",
    );
    assert_eq!(
        tagged(calls_of(&conditional, "f"), "__init__"),
        vec!["test.X".to_string()]
    );
}

/// Walrus-binding module targets: a walrus in a module-level store's target —
/// attribute object or augmented subscript — binds at module scope and
/// poisons the row, the way a right-hand-side walrus does.
#[test]
fn walrus_module_target_walrus_poisons() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let attr = functions_of_py(&format!(
        "{fx}x = Foo()\n(x := make()).attr = 1\ndef f():\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&attr, "f"), "m").is_empty());
    let aug = functions_of_py(&format!(
        "{fx}x = Foo()\nd[x := make()] += 1\ndef f():\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&aug, "f"), "m").is_empty());
}

/// Walrus-binding chained later targets: every nested store's target runs after
/// the current one, so a same-name callee use in any of them sees the
/// walrus value. The value read in the third row goes silent with them:
/// no one stamp serves it and the later target read together.
#[test]
fn walrus_chained_later_targets_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\n    def n(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n    def n(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "outer-inner",
            "x = Foo()\n    d[x := make()] = e[x.m()] = 1\n",
        ),
        (
            "attr-store",
            "x = Foo()\n    d[x := make()] = x.m().a = 1\n",
        ),
        (
            "value-read",
            "x = Foo()\n    d[x := make()] = e[x.m()] = x.n()\n",
        ),
        (
            "attr-outer",
            "x = Foo()\n    (x := make()).a = e[x.m()] = 1\n",
        ),
        (
            "nested-outer",
            "x = Foo()\n    y = d[x := make()] = e[x.m()] = 1\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
        assert!(tagged(calls, "n").is_empty(), "{label}: {calls:?}");
    }
    // The unchained value keeps its proof: no later target reads it.
    let functions = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    y = d[x := make()] = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding attribute later reads: the object scan takes the later-read
/// rule too — a call through the object after the walrus sees the
/// walrus value.
#[test]
fn walrus_attribute_later_read_goes_silent() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef g(q):\n    pass\ndef f():\n    x = Foo()\n    g((x := make()), x.m()).a = 1\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Walrus-binding unpack stores: a name the target also plain-stores keeps its
/// statement-start kill — the store runs before the walrus it shares
/// the statement with, so later reads see the store, not the old value.
#[test]
fn walrus_unpack_store_keeps_kill() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    x, d[x.m(), (x := make())] = make(), 1\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Walrus-binding deferred calls: a lambda body runs after the statement, so a
/// call through the name there needs the statement-start stamp to read
/// the post-statement value.
#[test]
fn walrus_deferred_call_keeps_kill() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    d[lambda: x.m(), (x := make())] = 1\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Walrus-binding condition branches: the condition runs first, whatever the
/// bytes say, so a branch reading through a condition-bound walrus
/// needs its own stamp where the branches sit.
#[test]
fn walrus_condition_branch_reads_new() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    d[x.m() if (x := make()) else 0] = 1\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
    // A conditional value keeps textual order: the branch reads sit
    // before the condition binds, so they keep the old value.
    let plain = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    y = x.m() if (x := make()) else 0\n",
    );
    assert_eq!(
        tagged(calls_of(&plain, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding comprehension filters: the filter runs before the element it
/// guards, so an element reading through a filter-bound walrus needs
/// its own stamp where the element sits.
#[test]
fn walrus_comp_filter_reads_new() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "list",
            "x = Foo()\n    d[[x.m() for _ in q if (x := make())]] = 1\n",
        ),
        (
            "set",
            "x = Foo()\n    d[{x.m() for _ in q if (x := make())}] = 1\n",
        ),
        (
            "dict",
            "x = Foo()\n    d[{x.m(): 0 for _ in q if (x := make())}] = 1\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Walrus-binding the generator filter form has its own owner: the filter
/// extra silences it, and the deferred keep stays out of that shape.
#[test]
fn walrus_comp_filter_genexp_reads_new() {
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    d[(x.m() for _ in q if (x := make()))] = 1\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
    // A read before the generator keeps the old value: the extra
    // starts where the generator sits, past it.
    let before = functions_of_py(
        "class Foo:\n    def k(self):\n        pass\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\ndef f():\n    x = Foo()\n    d[x.k(), (x.m() for _ in q if (x := make()))] = 1\n",
    );
    assert_eq!(
        tagged(calls_of(&before, "f"), "k"),
        vec!["test.Foo".to_string()]
    );
    assert!(tagged(calls_of(&before, "f"), "m").is_empty());
}

/// Walrus-binding pre-walrus reads inside later-running constructs: a read that
/// runs before the walrus keeps the old value, but no one stamp serves
/// it together with a later read of the same walrus — any stamp
/// silencing the later read also covers the earlier byte. Both halves
/// go silent as the safe-side cost.
#[test]
fn walrus_early_and_late_reads_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\n    def n(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n    def n(self):\n        pass\ndef make():\n    return Bar()\n";
    let cond = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[x.m() if x.n() and (x := make()) else 0].a = 1\n"
    ));
    assert!(tagged(calls_of(&cond, "f"), "m").is_empty());
    assert!(tagged(calls_of(&cond, "f"), "n").is_empty());
    let comp = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[[x.m() for _ in x.n() if (x := make())]].a = 1\n"
    ));
    assert!(tagged(calls_of(&comp, "f"), "m").is_empty());
    assert!(tagged(calls_of(&comp, "f"), "n").is_empty());
}

/// Walrus-binding reads that run after the walrus binds keep the start stamp:
/// generator bodies run per item at iteration, a comprehension loop
/// rebinds its walrus every trip, and stars evaluate before keywords.
#[test]
fn walrus_post_walrus_target_reads_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "genexp-tuple",
            "x = Foo()\n    d[(x.m() for _ in q), (x := make())] = 1\n",
        ),
        (
            "genexp-arg",
            "x = Foo()\n    d[g(x.m() for _ in q), (x := make())] = 1\n",
        ),
        (
            "list-tuple",
            "x = Foo()\n    d[[(x.m(), (x := make())) for _ in q]] = 1\n",
        ),
        (
            "list-filtercond",
            "x = Foo()\n    d[[0 for _ in q if x.m() if (x := make())]] = 1\n",
        ),
        (
            "dict-kv",
            "x = Foo()\n    d[{x.m(): (x := make()) for _ in q}] = 1\n",
        ),
        (
            "kw-star",
            "x = Foo()\n    d[g(k=x.m(), *[(x := make())])] = 1\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Walrus-binding early reads keep the old value: a generator's first
/// iterable evaluates at creation, and a keyword before a
/// later-keyword walrus runs before it binds.
#[test]
fn walrus_early_target_reads_keep_old() {
    let fx = "class Foo:\n    def m(self):\n        pass\n    def n(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n    def n(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body, member) in [
        (
            "genexp-iter",
            "x = Foo()\n    d[(0 for _ in x.m()), (x := make())] = x.n()\n",
            "m",
        ),
        (
            "genexp-iter-rhs",
            "x = Foo()\n    d[(0 for _ in x.m()), (x := make())] = x.n()\n",
            "n",
        ),
        (
            "later-kw",
            "x = Foo()\n    d[g(k=x.m(), v=(x := make()))] = x.n()\n",
            "m",
        ),
        (
            "later-kw-rhs",
            "x = Foo()\n    d[g(k=x.m(), v=(x := make()))] = x.n()\n",
            "n",
        ),
        (
            "later-dstar",
            "x = Foo()\n    d[g(k=x.m(), **{'v': (x := make())})] = x.n()\n",
            "m",
        ),
        (
            "later-dstar-rhs",
            "x = Foo()\n    d[g(k=x.m(), **{'v': (x := make())})] = x.n()\n",
            "n",
        ),
        (
            // A walrus in the same value runs inside it: the read
            // before it keeps the old value.
            "same-value-or",
            "x = Foo()\n    d[g(k=x.m() or (x := make()))] = 1\n",
            "m",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert_eq!(
            tagged(calls, member),
            vec!["test.Foo".to_string()],
            "{label}: {calls:?}"
        );
    }
}

/// Walrus-binding deferred reads through the right-hand side: a lambda or
/// generator body there runs after the target binds.
#[test]
fn walrus_rhs_deferred_reads_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "rhs-lambda",
            "x = Foo()\n    d[(x := make())] = lambda: x.m()\n",
        ),
        (
            "rhs-genexp",
            "x = Foo()\n    d[(x := make())] = (x.m() for _ in q)\n",
        ),
        (
            "rhs-lambda-attr",
            "x = Foo()\n    g((x := make())).a = lambda: x.m()\n",
        ),
        (
            "rhs-chained",
            "x = Foo()\n    y = d[(x := make())] = lambda: x.m()\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Walrus-binding attribute objects keep the start stamp too: a deferred or
/// loop-carried read inside the object runs after the walrus binds.
#[test]
fn walrus_attribute_deferred_reads_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "attr-lambda",
            "x = Foo()\n    g(lambda: x.m(), (x := make())).a = 1\n",
        ),
        (
            "attr-genexp",
            "x = Foo()\n    g((x.m() for _ in q), (x := make())).a = 1\n",
        ),
        (
            "attr-list-loop",
            "x = Foo()\n    g([(x.m(), (x := make())) for _ in q]).a = 1\n",
        ),
        (
            "attr-kw-star",
            "x = Foo()\n    g(k=x.m(), *[(x := make())]).a = 1\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// A comment inside a conditional target keeps the true edges:
/// the shape guard counts expressions, not extras. (A 1-space
/// continuation line parses as ERROR and the statement goes
/// invisible instead — indentation, not the comment, is the cause;
/// see the residuals pin.)
#[test]
fn walrus_conditional_comment_keeps_read() {
    let functions = functions_of_py(
        "class Foo:\n    def n(self):\n        pass\ndef f():\n    x = Foo()\n    q = 1\n    d[(x.n() if q  # note\n            else 0), (x := q)] = 1\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "n"),
        vec!["test.Foo".to_string()]
    );
    // The right-hand side keeps its edge too: without the exclusion
    // the comment trips the fail-closed shape guard and kills it.
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    let rhs = functions_of_py(&format!(
        "{fx}def f():\n    x = Foo()\n    d[(0 if flag  # note\n            else 1), (x := make())].a = x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&rhs, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
}

/// Walrus-binding accepted residuals, same-on-base: conditional and filter
/// walruses keep textual order outside plain targets, a plain
/// comprehension statement reads loop-carried, a star runs before
/// its keywords outside plain targets and augmented stores too,
/// and target or plain-value reads file the old type. Each files
/// Foo.
#[test]
fn walrus_ordering_residuals_match_base() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "cond-rhs",
            "x = Foo()\n    y = x.m() if (x := make()) else 0\n",
        ),
        (
            "comp-rhs",
            "x = Foo()\n    y = [x.m() for _ in q if (x := make())]\n",
        ),
        (
            "nested-comp",
            "x = Foo()\n    y = d[[x.m() for _ in q if (x := make())]] = 1\n",
        ),
        (
            "aug-sub",
            "x = Foo()\n    d[[x.m() for _ in q if (x := make())]] += 1\n",
        ),
        (
            "aug-cond",
            "x = Foo()\n    d[x.m() if (x := make()) else 0] += 1\n",
        ),
        (
            "nested-cond",
            "x = Foo()\n    y = g(x.m() if (x := make()) else 0).a = 1\n",
        ),
        (
            "plain-loop",
            "x = Foo()\n    [(x.m(), (x := make())) for _ in q]\n",
        ),
        (
            // A 1-space continuation parses as ERROR and the
            // statement goes invisible: the branch files Foo though
            // the condition binds first. Indentation, not ordering.
            "indent-1sp",
            "x = Foo()\n    d[x.m() if (x := make())\n else 0] = 1\n",
        ),
        (
            // A star runs before a keyword outside targets too, but
            // plain values keep textual order: the keyword files Foo
            // though the star binds first.
            "star-kw-rhs",
            "x = Foo()\n    y = g(k=x.m(), *[(x := make())])\n",
        ),
        (
            // Augmented stores keep textual order for every shape:
            // the target runs after the value reads.
            "aug-lambda",
            "x = Foo()\n    d[(lambda: x.m()), (x := make())] += 1\n",
        ),
        (
            "aug-genexp",
            "x = Foo()\n    d[(x.m() for _ in q), (x := make())] += 1\n",
        ),
        (
            "aug-loop",
            "x = Foo()\n    d[[(x.m(), (x := make())) for _ in q]] += 1\n",
        ),
        (
            "aug-kwstar",
            "x = Foo()\n    d[g(k=x.m(), *[(x := make())])] += 1\n",
        ),
        (
            // The target runs after the value: a target read sees the
            // walrus value, but files the old one.
            "target-after-value",
            "x = Foo()\n    d[x.m()] = (x := make())\n",
        ),
        (
            // A lambda in a plain value can only run after the rest
            // of the arguments bind, but files the old value.
            "lambda-plain-value",
            "x = Foo()\n    g(lambda: x.m(), (x := make()))\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert_eq!(
            tagged(calls, "m"),
            vec!["test.Foo".to_string()],
            "{label}: {calls:?}"
        );
    }
}

/// Walrus-binding kept pairs in chained stores stamp at the value start: a
/// deferred read before the walrus end still runs after the bind.
#[test]
fn walrus_chained_kept_reads_go_silent() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body) in [
        (
            "kept-lambda",
            "x = Foo()\n    y = d[(lambda: x.m()), (x := make())] = 1\n",
        ),
        (
            "kept-list-loop",
            "x = Foo()\n    y = d[[(x.m(), (x := make())) for _ in q]] = 1\n",
        ),
        (
            "kept-kw-star",
            "x = Foo()\n    y = d[g(k=x.m(), *[(x := make())])] = 1\n",
        ),
        (
            "kept-genexp",
            "x = Foo()\n    y = d[(x.m() for _ in q), (x := make())] = 1\n",
        ),
        (
            "kept-attr-lambda",
            "x = Foo()\n    y = g((lambda: x.m()), (x := make())).a = 1\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Non-ASCII fail-closed red-to-green: a function binding any non-ASCII name proves
/// nothing in its body — every `m` below files `test.Foo` today and
/// must go silent. Parameters, declarations, rebound names, class
/// names, delete leaves and type aliases all trigger.
#[test]
fn nonascii_binding_kills_function_body() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, body, caller) in [
        ("assign", "x = Foo()\n    \u{ff58} = make()\n    x.m()\n", "f"),
        ("walrus", "x = Foo()\n    (\u{ff58} := make())\n    x.m()\n", "f"),
        (
            "for-head",
            "x = Foo()\n    for \u{ff58} in q:\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "for-body",
            "x = Foo()\n    for y in q:\n        \u{ff58} = make()\n    x.m()\n",
            "f",
        ),
        (
            "import",
            "x = Foo()\n    import \u{ff58}\n    x.m()\n",
            "f",
        ),
        (
            "del-plain",
            "x = Foo()\n    del \u{ff58}\n    x.m()\n",
            "f",
        ),
        (
            "del-tuple",
            "x = Foo()\n    del (\u{ff58},)\n    x.m()\n",
            "f",
        ),
        (
            "with-as",
            "x = Foo()\n    with open() as \u{ff58}:\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "with-tuple",
            "x = Foo()\n    with open() as (\u{ff58}, y):\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "except-as",
            "x = Foo()\n    try:\n        pass\n    except E as \u{ff58}:\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "match",
            "x = Foo()\n    match y:\n        case [\u{ff58}]:\n            pass\n    x.m()\n",
            "f",
        ),
        (
            "def-name",
            "x = Foo()\n    def \u{ff47}():\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "class-name",
            "x = Foo()\n    class \u{ff23}:\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "cond-write",
            "x = Foo()\n    if q:\n        \u{ff58} = make()\n    x.m()\n",
            "f",
        ),
        (
            "while-write",
            "x = Foo()\n    while q:\n        \u{ff58} = make()\n    x.m()\n",
            "f",
        ),
        (
            "type-alias",
            "x = Foo()\n    type \u{ff58} = int\n    x.m()\n",
            "f",
        ),
        (
            "target-walrus",
            "x = Foo()\n    d[(\u{ff58} := make())] = 1\n    x.m()\n",
            "f",
        ),
        (
            "comp-filter",
            "x = Foo()\n    y = [1 for _ in q if (\u{ff58} := make())]\n    x.m()\n",
            "f",
        ),
        (
            "own-global",
            "global \u{ff58}\n    x = Foo()\n    x.m()\n",
            "f",
        ),
        (
            "nonlocal-declared",
            "x = Foo()\n    def g():\n        nonlocal \u{ff58}\n        \u{ff58} = make()\n    g()\n    x.m()\n",
            "f",
        ),
        // A non-ASCII declaration kills every name in every scope,
        // not just the name it spells.
        (
            "nonlocal-other-name",
            "x = Foo()\n    z = None\n    def g():\n        nonlocal \u{ff5a}\n        \u{ff5a} = make()\n    g()\n    x.m()\n",
            "f",
        ),
        (
            "inner-unrelated-dies",
            "x = Foo()\n    def g():\n        z = Bar()\n        nonlocal x\n        \u{ff58} = make()\n        z.m()\n    g()\n    x.m()\n",
            "g",
        ),
        (
            "closure-copy",
            "def g():\n        x.m()\n    x = Foo()\n    \u{ff58} = make()\n    g()\n",
            "g",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        let calls = calls_of(&functions, caller);
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
        let _ = label;
    }
    // A non-ASCII splat name kills first-statement reads too.
    let functions = functions_of_py(&format!(
        "{fx}def f(x: Foo, * # c\n    \u{ff58}):\n    x.m()\n"
    ));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
    // Default and typed parameters bind too.
    for body in [
        "def f(x: Foo, \u{ff59}=1):\n    x.m()\n",
        "def f(x: Foo, \u{ff59}: int):\n    x.m()\n",
        "def f(x: Foo, \u{ff59}: int = 1):\n    x.m()\n",
    ] {
        let functions = functions_of_py(&format!("{fx}{body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{body}: {calls:?}");
    }
    // A non-ASCII parameter kills first-statement reads too.
    let functions = functions_of_py(&format!("{fx}def f(x: Foo, \u{ff59}):\n    x.m()\n"));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Non-ASCII fail-closed red-to-green through the lookup gates: no function binds a
/// non-ASCII name, but a non-ASCII read, copy, factory head,
/// `__init__` head or dotted base proves nothing, so each shape
/// below must go silent.
#[test]
fn nonascii_lookup_proves_nothing_in_functions() {
    let fx = "class Foo:\n    def m(self):\n        pass\n";
    for (label, source, caller) in [
        (
            "bare-read",
            "\u{ff38} = Foo()\ndef f():\n    \u{ff38}.m()\n",
            "f",
        ),
        (
            "copy",
            "\u{ff38} = Foo()\ndef f():\n    y = \u{ff38}\n    y.m()\n",
            "f",
        ),
        (
            "factory-head",
            "class \u{ff23}:\n    def m(self):\n        pass\ndef f():\n    y = \u{ff23}()\n    y.m()\n",
            "f",
        ),
        (
            "dotted-base",
            "class \u{ff23}:\n    def m(self):\n        pass\ndef f():\n    \u{ff23}.m(1)\n",
            "f",
        ),
        (
            "dotted-field",
            "class Foo:\n    def m(self):\n        pass\nclass Box:\n    field = Foo()\n\u{ff42} = Box()\ndef f():\n    \u{ff42}.field.m()\n",
            "f",
        ),
        (
            "dotted-shadow",
            "class Foo:\n    def m(self):\n        pass\nclass \u{ff23}:\n    h = Foo()\ndef f():\n    C = make()\n    \u{ff23}.h.m()\n",
            "f",
        ),
        (
            "dotted-instance-shadow",
            "class Foo:\n    def m(self):\n        pass\nclass H:\n    def __init__(self):\n        self.h = Foo()\n\u{ff38} = H()\ndef f():\n    X = make()\n    \u{ff38}.h.m()\n",
            "f",
        ),
        (
            "lambda-read",
            "\u{ff38} = Foo()\ndef f():\n    g = lambda: \u{ff38}.m()\n    g()\n",
            "f",
        ),
        (
            "closure-read",
            "\u{ff38} = Foo()\ndef f():\n    def g():\n        \u{ff38}.m()\n    g()\n",
            "g",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}{source}"));
        let calls = calls_of(&functions, caller);
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
        let _ = label;
    }
}

/// Non-ASCII fail-closed red-to-green: a non-ASCII class head files no `__init__`
/// edge where a function reads it.
#[test]
fn nonascii_init_head_files_no_edge() {
    let functions = functions_of_py(
        "class \u{ff23}:\n    def m(self):\n        pass\ndef f():\n    \u{ff23}()\n",
    );
    let calls = calls_of(&functions, "f");
    assert!(tagged(calls, "__init__").is_empty(), "{calls:?}");
}

/// Non-ASCII fail-closed stay-green: reads never trigger, ASCII names stay precise,
/// and scopes stay isolated — each `m` below files its owner today
/// and must keep filing it.
#[test]
fn nonascii_function_scope_stay_green() {
    let fx = "class Foo:\n    def m(self):\n        pass\n";
    for (label, body, caller) in [
        (
            "read-print",
            "x = Foo()\n    print(\u{03c0})\n    x.m()\n",
            "f",
        ),
        (
            "read-assign",
            "x = Foo()\n    y = \u{03c0}\n    x.m()\n",
            "f",
        ),
        (
            "attr-kw-names",
            "x = Foo()\n    p.t\u{00ea}\u{0161}t(gl\u{00f6}bal=1)\n    x.m()\n",
            "f",
        ),
        (
            "del-subscript-use",
            "x = Foo()\n    del seq[\u{ff58}]\n    x.m()\n",
            "f",
        ),
        (
            "inner-local",
            "x = Foo()\n    def g():\n        \u{ff58} = make()\n    g()\n    x.m()\n",
            "f",
        ),
        (
            "sibling",
            "\u{ff58} = make()\ndef g():\n    x = Foo()\n    x.m()\n",
            "g",
        ),
        (
            "nested-param",
            "x = Foo()\n    def g(\u{ff59}):\n        pass\n    x.m()\n",
            "f",
        ),
        (
            "attr-store",
            "x = Foo()\n    self.\u{ff48} = 1\n    x.m()\n",
            "f",
        ),
        (
            "ascii-type-alias",
            "x = Foo()\n    type y = int\n    x.m()\n",
            "f",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f():\n    {body}"));
        // The sibling row defines `g` at module level instead.
        let functions = if label == "sibling" {
            functions_of_py(&format!("{fx}{body}"))
        } else {
            functions
        };
        let calls = calls_of(&functions, caller);
        assert_eq!(
            tagged(calls, "m"),
            vec!["test.Foo".to_string()],
            "{label}: {calls:?}"
        );
    }
    // A module-level fullwidth write never reaches function bodies.
    let functions = functions_of_py(&format!(
        "{fx}\u{ff58} = make()\ndef f():\n    x = Foo()\n    x.m()\n"
    ));
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    // A class-body fullwidth binding keeps the module proof: the
    // `__init__` row still files `test.C` beside the unproven `m`.
    let (_, dispatch, _) = sites_of_py(
        "def make():\n    pass\nclass C:\n    \u{ff59} = make()\n    def m(self):\n        pass\nC().m()\n",
    );
    let init: Vec<_> = dispatch
        .iter()
        .filter(|site| site.member == "__init__")
        .collect();
    assert_eq!(init.len(), 1, "{dispatch:?}");
    assert_eq!(
        init[0].receiver_type.as_deref(),
        Some("test.C"),
        "{dispatch:?}"
    );
    // The module alias row keeps its legacy `module:m` receiver.
    let (_, dispatch, _) = sites_of_py("import m as \u{ff46}\nalias = \u{ff46}\nalias.x()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "x", "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("module:m"),
        "{dispatch:?}"
    );
    // A generic alias with a non-ASCII parameter keeps the
    // proof: only the head binds.
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\ndef f():\n    x = Foo()\n    type Y[\u{ff54}] = list[\u{ff54}]\n    x.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Foo".to_string()]
    );
    // A module-level fullwidth read keeps its legacy proof: the
    // receiver gates only fire inside functions.
    let (_, dispatch, _) =
        sites_of_py("class Foo:\n    def m(self):\n        pass\n\u{ff38} = Foo()\n\u{ff38}.m()\n");
    assert_eq!(dispatch.len(), 1, "{dispatch:?}");
    assert_eq!(dispatch[0].member, "m", "{dispatch:?}");
    assert_eq!(
        dispatch[0].receiver_type.as_deref(),
        Some("test.Foo"),
        "{dispatch:?}"
    );
    // A module-level factory call and dotted read through a
    // non-ASCII head keep their legacy proofs: the gates only
    // fire inside functions.
    for (source, member, receiver) in [
        ("class \u{ff23}:\n    def m(self):\n        pass\nY = \u{ff23}()\nY.m()\n", "m", "test.\u{ff23}"),
        ("class Foo:\n    def m(self):\n        pass\nclass \u{ff23}:\n    h = Foo()\n\u{ff23}.h.m()\n", "m", "test.Foo"),
        ("class Foo:\n    def m(self):\n        pass\nclass H:\n    def __init__(self):\n        self.h = Foo()\n\u{ff38} = H()\n\u{ff38}.h.m()\n", "m", "test.Foo"),
    ] {
        let (_, dispatch, _) = sites_of_py(source);
        let rows: Vec<_> = dispatch.iter().filter(|site| site.member == member).collect();
        assert_eq!(rows.len(), 1, "{source:?}: {dispatch:?}");
        assert_eq!(rows[0].receiver_type.as_deref(), Some(receiver), "{source:?}: {dispatch:?}");
    }
    // A module-level class attribute copied from a fullwidth name
    // keeps its proof: the constructor gates only fire for classes
    // nested in a function.
    let functions = functions_of_py(
        "class Foo:\n    def m(self):\n        pass\n\u{ff38} = Foo()\nclass H:\n    h = \u{ff38}\n    def n(self):\n        self.h.m()\n",
    );
    assert_eq!(
        tagged(calls_of(&functions, "n"), "m"),
        vec!["test.Foo".to_string()]
    );
    // A classmethod whose first parameter is a splat keeps its
    // proof: the star binds the name, and the seeding reads it
    // as written.
    for source in [
        "class C:\n    def m(self):\n        pass\n    @classmethod\n    def build(*args):\n        args.n()\n",
        "class C:\n    def m(self):\n        pass\n    @classmethod\n    def build(**kw):\n        kw.n()\n",
    ] {
        let functions = functions_of_py(source);
        assert!(tagged(calls_of(&functions, "build"), "n").is_empty());
    }
    // ASCII `global x` plus a fullwidth write stays silent: the
    // global already poisoned the module name.
    let functions = functions_of_py(
        "x = None\ndef g():\n    global x\n    x = make()\ndef f():\n    global x\n    x = Foo()\n    \u{ff59} = 1\n    g()\n    x.m()\n",
    );
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// Non-ASCII fail-closed same-on-base residuals, deferred to a follow-up non-ASCII round: the `self.m()`
/// floor stays textual, the ASCII closure-class bypass and the
/// unmodelled ASCII type alias keep today's behavior, and module
/// namespace writes never reach function bodies. The two `with` rows
/// whose target rebinds `x` (a tuple leaf, a starred leaf) file no tag
/// since with-tuple leaves stamp: only uses keep their tags.
#[test]
fn nonascii_deferred_residuals_match_base() {
    for (label, source, caller, member, owners) in [
        (
            "self-floor",
            "class Box:\n    def touch(self):\n        self.\u{ff4d}()\n",
            "touch",
            "\u{ff4d}",
            vec!["test.Box"],
        ),
        (
            "closure-class-bypass",
            "class C:\n    def m(self):\n        pass\ndef f():\n    def g():\n        C.m(1)\n    C = make()\n    g()\n",
            "g",
            "m",
            vec!["test.C"],
        ),
        (
            "ascii-type-alias",
            "class Foo:\n    def m(self):\n        pass\ndef f():\n    x = Foo()\n    type x = int\n    x.m()\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
        (
            "with-star-ascii",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx):\n    x = Foo()\n    with ctx as (other, *x):\n        pass\n    x.m()\n",
            "f",
            "m",
            vec![],
        ),
        (
            "with-star-attr",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *obj.x):\n        pass\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
        (
            "with-star-sub",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *seq[x]):\n        pass\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
        (
            "with-star-attr-nonascii",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *obj.\u{ff58}):\n        pass\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
        (
            "with-star-sub-nonascii",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *seq[\u{ff58}]):\n        pass\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
        (
            "with-tuple-ascii",
            "class Foo:\n    def m(self):\n        pass\ndef f(x: Foo, ctx):\n    x = Foo()\n    with ctx as (other, x):\n        pass\n    x.m()\n",
            "f",
            "m",
            vec![],
        ),
        (
            "module-namespace",
            "class Foo:\n    def m(self):\n        pass\nx = Foo()\ndef g():\n    global \u{ff58}\n    \u{ff58} = make()\ndef f():\n    x.m()\n",
            "f",
            "m",
            vec!["test.Foo"],
        ),
    ] {
        let functions = functions_of_py(source);
        let calls = calls_of(&functions, caller);
        let owners: Vec<String> = owners.into_iter().map(str::to_string).collect();
        assert_eq!(tagged(calls, member), owners, "{label}: {calls:?}");
    }
}

/// Non-ASCII fail-closed stay-green, round 2: subscript targets read their index,
/// and comments bind nothing — each `m` files its owner today only
/// by accident of the over-broad trigger, and must keep filing it.
#[test]
fn nonascii_subscript_and_comment_stay_green() {
    let fx = "class Foo:\n    def m(self):\n        pass\n";
    for (label, source) in [
        (
            "sub-assign",
            "def f(x: Foo, seq):\n    x.m()\n    seq[\u{ff58}] = 1\n",
        ),
        (
            "sub-aug",
            "def f(x: Foo, seq):\n    x.m()\n    seq[\u{ff58}] += 1\n",
        ),
        (
            "sub-for",
            "def f(x: Foo, seq):\n    x.m()\n    for seq[\u{ff58}] in q:\n        pass\n",
        ),
        (
            "splat-comment",
            "def f(x: Foo, * # \u{03b1}\n    rest):\n    x.m()\n",
        ),
        (
            "dsplat-comment",
            "def f(x: Foo, ** # \u{03b1}\n    kw):\n    x.m()\n",
        ),
        (
            "typed-splat-comment",
            "def f(x: Foo, * # \u{03b1}\n    rest: int):\n    x.m()\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}{source}"));
        let calls = calls_of(&functions, "f");
        assert_eq!(
            tagged(calls, "m"),
            vec!["test.Foo".to_string()],
            "{label}: {calls:?}"
        );
    }
}

/// Non-ASCII fail-closed red-to-green, round 2: delete wrappers, deleted walruses
/// and generic aliases bind — each `m` files `test.Foo` today and
/// must go silent.
#[test]
fn nonascii_delete_and_alias_kill_function_body() {
    let fx = "class Foo:\n    def m(self):\n        pass\n";
    for (label, body) in [
        ("del-paren", "x.m()\n    del (\u{ff58})\n"),
        ("del-multi", "x.m()\n    del \u{ff58}, other\n"),
        ("del-walrus", "x.m()\n    del seq[(\u{ff58} := 1)]\n"),
        ("del-attr-walrus", "x.m()\n    del (\u{ff58} := obj).attr\n"),
        (
            "with-star",
            "x.m()\n    with ctx as (other, *\u{ff58}):\n        pass\n",
        ),
        (
            "with-sub-walrus",
            "x.m()\n    with ctx as arr[(\u{ff58} := obj)]:\n        pass\n",
        ),
        (
            "with-star-paren",
            "x.m()\n    with ctx as (other, *(\u{ff58})):\n        pass\n",
        ),
        (
            "with-star-list",
            "x.m()\n    with ctx as (other, *[\u{ff58}]):\n        pass\n",
        ),
        ("chained-mid", "x.m()\n    other = \u{ff58} = obj\n"),
        ("chained-inner", "x.m()\n    a = b = \u{ff58} = obj\n"),
        ("chained-tuple", "x.m()\n    a = (\u{ff58}, y) = obj\n"),
        ("generic-alias", "x.m()\n    type \u{ff58}[T] = list[T]\n"),
    ] {
        let source = format!("{fx}def f(x: Foo, seq):\n    x = Foo()\n    {body}");
        let functions = functions_of_py(&source);
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Non-ASCII fail-closed red-to-green through identifier copies: a fullwidth name
/// copied through the constructor or a nested class attribute proves
/// nothing — each `m` files `test.Foo` today and must go silent.
#[test]
fn nonascii_copied_names_prove_nothing() {
    for (label, source, caller) in [
        (
            "ctor-copy",
            "class Foo:\n    def m(self):\n        pass\n\u{ff46} = Foo()\nclass Box:\n    def __init__(self):\n        self.field = \u{ff46}\n    def f(self):\n        self.field.m()\n",
            "f",
        ),
        (
            "nested-attr-copy",
            "class Foo:\n    def m(self):\n        pass\n\u{ff46} = Foo()\ndef f():\n    class Box:\n        field = \u{ff46}\n    b = Box()\n    b.field.m()\n",
            "f",
        ),
        (
            "ctor-param-shadow",
            "class Foo:\n    def m(self):\n        pass\n\u{ff38} = Foo()\nclass H:\n    def __init__(self, X):\n        self.h = \u{ff38}\n    def g(self):\n        self.h.m()\n",
            "g",
        ),
        (
            "ctor-factory-shadow",
            "class \u{ff23}:\n    def m(self):\n        pass\nclass H:\n    def __init__(self, C):\n        self.h = \u{ff23}()\n    def g(self):\n        self.h.m()\n",
            "g",
        ),
        (
            "nested-attr-shadow",
            "class Foo:\n    def m(self):\n        pass\n\u{ff38} = Foo()\ndef f():\n    X = make()\n    class H:\n        h = \u{ff38}\n    H.h.m()\n",
            "f",
        ),
        (
            "nested-factory",
            "class \u{ff23}:\n    def m(self):\n        pass\ndef f():\n    class H:\n        h = \u{ff23}()\n    H.h.m()\n",
            "f",
        ),
        (
            "fn-copy-shadow",
            "class Foo:\n    def m(self):\n        pass\n\u{ff38} = Foo()\ndef f(X):\n    y = \u{ff38}\n    y.m()\n",
            "f",
        ),
    ] {
        let functions = functions_of_py(source);
        let calls = calls_of(&functions, caller);
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Non-ASCII fail-closed documents an ASCII side effect of the wider collectors: a
/// loop body deleting or aliasing a name kills later reads of it,
/// the correct direction — each `m` files `test.Foo` on the base
/// commit and goes silent here.
#[test]
fn ascii_loop_collector_kills_later_reads() {
    let fx =
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n";
    for (label, body) in [
        (
            "del-paren",
            "x = Foo()\n    for y in q:\n        del (x,)\n    x.m()\n",
        ),
        (
            "del-list",
            "x = Foo()\n    for y in q:\n        del [x]\n    x.m()\n",
        ),
        (
            "type-alias",
            "x = Foo()\n    for y in q:\n        type x = int\n    x.m()\n",
        ),
        (
            "with-as-star",
            "x = Foo()\n    for y in q:\n        with ctx as (a, *x):\n            pass\n    x.m()\n",
        ),
        (
            "chain-rebind",
            "x = Foo()\n    for y in q:\n        a = x = Bar()\n    x.m()\n",
        ),
        (
            "chain-tuple",
            "x = Foo()\n    for y in q:\n        a = (x, y) = p\n    x.m()\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}def f(q):\n    {body}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Non-ASCII fail-closed: a non-ASCII `nonlocal` reaches every function scope, even
/// a sibling defined before the holder — each `m` below is silent.
#[test]
fn nonascii_nonlocal_kills_all_scopes() {
    let fx = "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\ndef make():\n    return Bar()\n";
    for (label, source, caller) in [
        (
            "older-sibling",
            "def h():\n    x = Foo()\n    x.m()\ndef f():\n    z = None\n    def g():\n        nonlocal \u{ff5a}\n        \u{ff5a} = make()\n    g()\n",
            "h",
        ),
        (
            "younger-sibling",
            "def f():\n    z = None\n    def g():\n        nonlocal \u{ff5a}\n        \u{ff5a} = make()\n    g()\ndef h():\n    x = Foo()\n    x.m()\n",
            "h",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}{source}"));
        let calls = calls_of(&functions, caller);
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// Guards walrus right-hand-side semantics against the non-ASCII trigger: a read after a walrus in the same right-hand side sees
/// the walrus value, so each `m` below stays silent — on base and
/// on tip alike.
#[test]
fn walrus_rhs_reads_see_walrus_value() {
    let fx =
        "class Foo:\n    def m(self):\n        pass\nclass Bar:\n    def m(self):\n        pass\n";
    for (label, source) in [
        (
            "tuple-read",
            "def f(x: Foo):\n    result = ((x := unknown()), x.m())\n",
        ),
        (
            "list-read",
            "def f():\n    x = Foo()\n    y = [(x := Bar()), x.m()]\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}{source}"));
        let calls = calls_of(&functions, "f");
        assert!(tagged(calls, "m").is_empty(), "{label}: {calls:?}");
    }
}

/// A default value evaluates in the enclosing scope, so a non-ASCII
/// factory there proves nothing: `def f(a=Ｃ())` files
/// `__init__ -> test.Ｃ` today and must go silent.
#[test]
fn nonascii_factory_in_default_value_proves_nothing() {
    let source =
        "class \u{ff23}:\n    def __init__(self):\n        pass\ndef f(a=\u{ff23}()):\n    pass\n";
    let functions = functions_of_py(source);
    let calls = calls_of(&functions, "f");
    assert!(
        calls
            .iter()
            .all(|e| !matches!(e, semcode::CallEdge::Tagged { .. })),
        "{calls:?}"
    );
}

/// A chained store through a subscript never rebinds its index,
/// and a starred member or index spelling is a read, never a
/// bind: each `m` below files `test.Foo` on base and on tip.
#[test]
fn chained_subscript_and_nested_heads_stay_green() {
    let fx = "class Foo:\n    def m(self):\n        pass\n";
    for (label, source) in [
        (
            "chain-sub-loop",
            "def f(q, seq, obj):\n    x = Foo()\n    for y in q:\n        a = b = seq[x] = obj\n    x.m()\n",
        ),
        (
            "chain-sub-straight",
            "def f(x: Foo, seq, obj):\n    x.m()\n    a = b = seq[\u{ff58}] = obj\n",
        ),
        (
            "star-nested-attr",
            "def f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *obj.field.\u{ff58}):\n        pass\n",
        ),
        (
            "star-nested-sub",
            "def f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *seq[0][\u{ff58}]):\n        pass\n",
        ),
        (
            "with-star-head-attr",
            "def f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *\u{ff4f}\u{ff42}\u{ff4a}.x):\n        pass\n",
        ),
        (
            "with-star-head-sub",
            "def f(x: Foo, ctx, obj, seq):\n    x = Foo()\n    x.m()\n    with ctx as (other, *\u{ff53}\u{ff45}\u{ff51}[x]):\n        pass\n",
        ),
        (
            "loop-with-star-attr",
            "def f(q, ctx, x, h):\n    x = Foo()\n    for y in q:\n        with ctx as (a, *x.h):\n            pass\n    x.m()\n",
        ),
        (
            "star-call-attr",
            "def f(x: Foo, ctx):\n    x = Foo()\n    x.m()\n    with ctx as (other, *\u{ff48}().field):\n        pass\n",
        ),
        (
            "star-call-sub",
            "def f(x: Foo, ctx):\n    x = Foo()\n    x.m()\n    with ctx as (other, *\u{ff48}()[0]):\n        pass\n",
        ),
    ] {
        let functions = functions_of_py(&format!("{fx}{source}"));
        let calls = calls_of(&functions, "f");
        assert_eq!(tagged(calls, "m"), vec!["test.Foo"], "{label}: {calls:?}");
    }
}

/// Class-header refusals: the alias target's class header is
/// refused by rule (metaclass, call, subscript, rebound-object,
/// star-import, unpacking, decorated or shadowed base, second
/// definition), so the alias call files its exact as-written edge
/// list. Same before and after call-site proving.
#[test]
fn class_header_aliases_stay_bare() {
    const OBJECT_FIXTURE: &str = "from m import *\nclass Widget(object):\n    def __init__(self):\n        pass\n    def m(self):\n        pass\nclass Gadget:\n    def __init__(self):\n        pass\n    def m(self):\n        pass\n";
    for (_label, fixture, tail, caller, expected) in [
        (
            "metaclass-base",
            ALIAS_FIXTURE,
            "class M:\n    pass\ndef f():\n    class K(metaclass=M):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "header-direct-control",
            ALIAS_FIXTURE,
            "class M:\n    pass\ndef f():\n    class K(metaclass=M):\n        pass\n    K()\n",
            "f",
            vec![plain("K"), init("test.f.<locals>.K")],
        ),
        (
            "call-base",
            ALIAS_FIXTURE,
            "def mk():\n    pass\ndef f():\n    class K(mk()):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("mk")],
        ),
        (
            "subscript-base",
            ALIAS_FIXTURE,
            "def f():\n    class K((Gadget,)[0]):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "module-rebound-object",
            ALIAS_FIXTURE,
            "object = Gadget\ndef f():\n    class K(object):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "star-import-object-base",
            OBJECT_FIXTURE,
            "def f():\n    Alias = Widget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "binding-direct-control",
            OBJECT_FIXTURE,
            "def f():\n    Widget()\n",
            "f",
            vec![plain("Widget"), init("test.Widget")],
        ),
        (
            "unpack-base",
            ALIAS_FIXTURE,
            "def f():\n    class K(**{}):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "star-base",
            ALIAS_FIXTURE,
            "def f():\n    class K(*[Gadget]):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "two-hop-metaclass",
            ALIAS_FIXTURE,
            "class M:\n    pass\ndef f():\n    class B(metaclass=M):\n        pass\n    class K(B):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "decorated-base",
            ALIAS_FIXTURE,
            "def deco(c):\n    return c\ndef f():\n    @deco\n    class B:\n        pass\n    class K(B):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "local-shadowing-base",
            ALIAS_FIXTURE,
            "class Base:\n    pass\ndef f():\n    Base = Gadget\n    class K(Base):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "local-object-base",
            ALIAS_FIXTURE,
            "def f():\n    object = Gadget\n    class K(object):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "enclosing-object-base",
            ALIAS_FIXTURE,
            "def f():\n    object = Gadget\n    def g():\n        class K(object):\n            pass\n        Alias = K\n        Alias()\n    g()\n",
            "g",
            vec![plain("Alias")],
        ),
        // The second-class fixture deliberately repeats `class Widget`: the second
        // definition catches a rule-3 failure. Split in
        // two: the combined row could never fail (dedup merges a
        // leaked alias edge with the direct call's own edges).
        (
            "second-class-killer",
            ALIAS_FIXTURE,
            "class Widget:\n    def __init__(self):\n        pass\ndef g():\n    Alias = Widget\n    Alias()\n",
            "g",
            vec![plain("Alias")],
        ),
        (
            "type-position-direct-control",
            ALIAS_FIXTURE,
            "class Widget:\n    def __init__(self):\n        pass\ndef h():\n    Widget()\n",
            "h",
            vec![plain("Widget"), init("test.Widget")],
        ),
    ] {
        expect_calls(&format!("{fixture}{tail}"), caller, &expected);
    }
}

const FOLDED_GUARD_FIX: &str =
    "def f(x):\n    Alias = Widget\n    match x:\n        case _ if (Alias := Gadget):\n            pass\n    Alias()\n";

/// Binding refusals: the alias binding itself is refused
/// (decorated or imported right-hand side, rebound, conditional,
/// smuggled, annotated, walrus-poisoned, folded match guard), so
/// the alias call files its exact as-written edge list. Same
/// before and after call-site proving.
#[test]
fn binding_aliases_stay_bare() {
    for (_label, tail, caller, expected) in [
        (
            "decorated-rhs",
            "def deco(c):\n    return c\ndef f():\n    Alias = deco(Widget)\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("deco")],
        ),
        (
            "import-shape",
            "def f():\n    from m import Widget\n    Alias = Widget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "rebind-in-fn",
            "def f():\n    Alias = Widget\n    Widget = Gadget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "same-fn-rebind",
            "def f():\n    Alias = Widget\n    Alias = Gadget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "conditional-alias",
            "def f(c):\n    if c:\n        Alias = Widget\n    else:\n        Alias = Gadget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "loop-closure-smuggle",
            "def f(q):\n    Alias = Widget\n    for y in q:\n        Alias()\n        def h():\n            nonlocal Alias\n            Alias = Gadget\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "lambda-smuggle-expr",
            "def smuggle(x):\n    return x\ndef f():\n    Alias = Widget\n    Alias() if smuggle(lambda: Alias) else None\n",
            "f",
            vec![plain("Alias"), plain("smuggle")],
        ),
        (
            "annotated-alias",
            "def f():\n    Alias: type = Widget\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "walrus-in-comprehension",
            "def f():\n    Alias = Widget\n    [g(Alias := Gadget) for _ in xs]\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("g")],
        ),
        (
            "walrus-in-call",
            "def f():\n    Alias = Widget\n    g(Alias := Gadget)\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("g")],
        ),
        ("folded-guard", FOLDED_GUARD_FIX, "f", vec![plain("Alias")]),
    ] {
        expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), caller, &expected);
    }
    // The folded guard files no dispatch row either (see the guard-half pin
    // for this shape).
    let (_, dispatch, _) = sites_of_py(&format!("{ALIAS_FIXTURE}{FOLDED_GUARD_FIX}"));
    assert!(dispatch.is_empty(), "{dispatch:?}");
}

/// Nested-reader silents: reads through the alias
/// from a nested scope prove nothing. Same before and after
/// call-site proving.
#[test]
fn nested_reader_aliases_stay_bare() {
    // Single row: the fullwidth reader pins g while f may change under call-site proving.
    expect_calls(
        &format!(
            "{ALIAS_FIXTURE}def f():\n    Alias = Widget\n    Alias()\n    def g():\n        \u{ff21}lias()\n"
        ),
        "g",
        &[plain("\u{ff21}lias")],
    );
    // Outer-call row: the outer call stays bare.
    expect_calls(
        &format!(
            "{ALIAS_FIXTURE}def f():\n    Alias = Widget\n    Alias()\n    def g():\n        \u{ff21}lias()\n"
        ),
        "f",
        &[plain("Alias")],
    );
}

/// Type-position reads: f also reads the alias in a
/// type-parameter bound, a type statement, a generic class
/// header or a parameter annotation, so the call files its
/// exact as-written edge list. Same before and after call-site proving.
#[test]
fn type_position_aliases_stay_bare() {
    for (_label, tail, caller, expected) in [
        (
            "type-param-bound",
            "def f():\n    Alias = Widget\n    def g[T: Alias]():\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "type-statement",
            "def f():\n    Alias = Widget\n    type X = Alias\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "generic-call-base",
            "def f():\n    Alias = Widget\n    class K[T](Alias()):\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "annotation-reader",
            "def f():\n    Alias = Widget\n    def g(x: Alias) -> Alias:\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "N2-doubly-nested-reader",
            "def f():\n    Alias = Widget\n    def g():\n        def h():\n            Alias()\n    Alias()\n",
            "f",
            vec![plain("Alias")],
        ),
    ] {
        expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), caller, &expected);
    }
}

/// Parameter-annotation call: an alias called in one never
/// proves (annotations are not guaranteed to run). The outer call
/// stays bare because the header read vetoes it (N2); N2 skips the
/// header site itself, so only X2 guards it. Dropping the annotation-call veto
/// files the header's pair into f. The `g` row pins
/// where the header call is attributed; it reds under no weakening.
#[test]
fn annotation_arg_call_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x: Alias()):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "g", &[plain("Alias")]);
}

/// Return-annotation call: an alias called in one never
/// proves. Dropping the annotation-call veto files the header's pair into f.
#[test]
fn annotation_return_call_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g() -> Alias():\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "g", &[plain("Alias")]);
}

/// Function-local annotation call: an alias called in one
/// never proves on any version (locals never run). f claims the
/// site itself, so no outer call is needed. Dropping the annotation-call veto files the pair.
#[test]
fn local_annotation_call_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    y: Alias() = 1\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-only annotation control: it stays bare
/// because no function claims the name (recall residual, not a
/// veto). It cannot rule out the header leak; the tests above can.
#[test]
fn header_only_annotation_call_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x: Alias()):\n        pass\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "g", &[plain("Alias")]);
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[]);
}

/// Type-parameter-bound call: one there never proves;
/// `"type"` covers it now that its own arm is gone. Dropping the annotation-call veto
/// or removing the type-parameter arms (X2 then covers only annotations) files the pair into f.
#[test]
fn type_bound_call_stays_bare() {
    let tail =
        "def f():\n    Alias = Widget\n    def g[T: Alias()]():\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Type-alias-value call: one there never proves;
/// `"type"` covers it now that its own arm is gone. Dropping the annotation-call veto
/// or removing the type-parameter arms files the pair. No outer call is needed: with no nested
/// function to claim it first, f claims the raw `Alias()` itself.
#[test]
fn type_alias_call_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    type X = Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-lambda shape: a lambda body inside a default takes no header
/// exemption, so its read vetoes the outer call. Bypassing the carve-out
/// files the pair into f. Skipping lambda subtrees reds
/// it too, through the same veto path.
#[test]
fn lambda_in_default_stays_bare() {
    let tail =
        "def f():\n    Alias = Widget\n    def g(x=lambda: Alias):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-lambda shape: a lambda body inside a decorator takes no header
/// exemption. The decorator's own name still files (it runs at def
/// time); only the alias pair is refused. Bypassing the carve-out files the pair;
/// skipping lambda subtrees reds it too.
#[test]
fn lambda_in_decorator_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    @deco(lambda: Alias)\n    def g():\n        pass\n    Alias()\n";
    let src = format!("{ALIAS_FIXTURE}def deco(fn):\n    return fn\n{tail}");
    expect_calls(&src, "f", &[plain("Alias"), plain("deco")]);
}

/// Header-lambda shape: a lambda body inside a base call takes no header
/// exemption. The callee still files; only the alias pair is
/// refused. Bypassing the carve-out files the pair; skipping lambda subtrees reds it too.
#[test]
fn lambda_in_base_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    class K(mk(lambda: Alias)):\n        pass\n    Alias()\n";
    let src = format!("{ALIAS_FIXTURE}def mk(fn):\n    return fn\n{tail}");
    expect_calls(&src, "f", &[plain("Alias"), plain("mk")]);
}

/// Header-lambda precision flip: even an eager lambda default sits
/// inside the lambda boundary, so uniformity silences it (the
/// true edge it loses is the accepted cost). Bypassing the carve-out files the pair;
/// skipping lambda subtrees reds it too.
#[test]
fn lambda_default_twin_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=lambda y=Alias: y):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-lambda shape: a deferred genexp body inside a default takes no
/// header exemption. Bypassing the carve-out files the pair.
#[test]
fn genexp_in_default_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=(Alias for _ in xs)):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-lambda precision flip: a shadowed genexp element reads the
/// local target, yet uniformity silences it (accepted cost). Bypassing the carve-out
/// files the pair.
#[test]
fn shadowed_genexp_element_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=(Alias for Alias in xs)):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-lambda precision flip: a genexp's first iterable runs at
/// def time, yet uniformity silences it, unlike the listcomp
/// control below (accepted cost). Bypassing the carve-out files the pair.
#[test]
fn genexp_first_iterable_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=(y for y in (Alias,))):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Eager-listcomp control: one in a default runs
/// at def time, so it still proves (tuple wrap needs no iterable
/// Widget). Green before and after; guards against over-blocking.
#[test]
fn eager_listcomp_default_proves() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=[y for y in (Alias,)]):\n        pass\n    Alias()\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Header-walrus shape: a walrus in a nested def default binds the capture
/// scope, so the alias is written twice. Bypassing the shared helper
/// files the pair into f.
#[test]
fn def_default_walrus_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=(Alias := Gadget)):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a typed default binds too. Bypassing the shared helper files
/// the pair.
#[test]
fn typed_default_walrus_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    def g(x: int = (Alias := Gadget)):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a class base binds the capture scope.
/// Bypassing the shared helper files the pair.
#[test]
fn class_base_walrus_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    class K((Alias := Gadget)):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a module-level def default rebinds a
/// module alias before any use. Bypassing the shared helper files the pair into f.
#[test]
fn module_capture_walrus_stays_bare() {
    let tail = "Alias = Widget\ndef g(x=(Alias := Gadget)):\n    pass\ndef f():\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a module-level def default counts as a
/// module write of the RHS, so the single-binding check fires. Bypassing the shared helper files test.Widget.
#[test]
fn module_header_walrus_counts_for_r3() {
    let tail =
        "def g(x=(Widget := Gadget)):\n    pass\ndef f():\n    Alias = Widget\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a nested def default rebinds the RHS,
/// so the rebound check fires (Alias is Gadget at runtime). Bypassing the shared helper files test.Widget.
#[test]
fn nested_default_walrus_rebinds_rhs() {
    let tail = "def f():\n    def g(x=(Widget := Gadget)):\n        pass\n    Alias = Widget\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a nested lambda default rebinds the
/// RHS through the shared helper. Bypassing it files test.Widget.
#[test]
fn lambda_default_walrus_rebinds_rhs() {
    let tail =
        "def f():\n    g = lambda x=(Widget := Gadget): x\n    Alias = Widget\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a base chain read through a walrus-rebound base is
/// refused (the base is Gadget at runtime; K is the RHS here, Widget is
/// K's base). Bypassing the shared helper files the local K.
#[test]
fn chained_base_reads_rebound_rhs() {
    let tail = "def f():\n    def g(x=(Widget := Gadget)):\n        pass\n    class K(Widget):\n        pass\n    Alias = K\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Header-walrus shape: a walrus in a nested class header rebinds the RHS
/// (a walrus is not a class statement, so the single-binding check does not own it).
/// Bypassing the shared helper files test.Widget.
#[test]
fn class_header_walrus_rebinds_rhs() {
    let tail = "class Widget:\n    pass\nclass Gadget:\n    pass\ndef f():\n    class K((Widget := Gadget)):\n        pass\n    Alias = Widget\n    Alias()\n";
    expect_calls(tail, "f", &[plain("Alias")]);
}

/// Nested-lambda header walrus: one there
/// binds the capture scope too. With blind lambda headers, the pair
/// files into f.
#[test]
fn nested_lambda_walrus_stays_bare() {
    let tail = "def f():\n    Alias = Widget\n    g = lambda x=(lambda y=(Alias := Gadget): y): x\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A walrus in a nested lambda body binds only if called,
/// so the capture scope keeps its edge. Nothing flips it: no
/// veto fires either leg.
#[test]
fn uncalled_lambda_body_walrus_proves() {
    let tail = "def f():\n    Alias = Widget\n    g = lambda x=(lambda: (Alias := Gadget)): x\n    Alias()\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// A nested lambda sitting in the outer body evaluates
/// only if the body runs, so its header walrus binds nothing
/// at def time either. Nothing flips it.
#[test]
fn deferred_lambda_header_walrus_proves() {
    let tail = "def f():\n    Alias = Widget\n    g = lambda: (lambda y=(Alias := Gadget): y)\n    Alias()\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Factory-built annotation case: an annotated binding built by a factory call
/// files the factory and the as-written name, never an
/// initializer for the annotation.
#[test]
fn annotated_binding_stays_bare() {
    let src = "class Widget:\n    def __init__(self):\n        pass\ndef make():\n    return Widget()\ndef f():\n    x: Widget = make()\n    x()\n";
    expect_calls(src, "f", &[plain("make"), plain("x")]);
    expect_calls(src, "make", &[plain("Widget"), init("test.Widget")]);
}

/// Suite-decorator half: an alias used as a method decorator
/// files its as-written name; the direct decorator call files
/// the initializer. (The decorated-body canary is call-site-proving scope.)
#[test]
fn suite_decorator_alias_stays_bare() {
    let aliased = "def f():\n    Alias = Widget\n    class K:\n        @Alias()\n        def m(self):\n            pass\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{aliased}"), "f", &[plain("Alias")]);
    let direct =
        "def f():\n    class K:\n        @Widget()\n        def m(self):\n            pass\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{direct}"),
        "f",
        &[plain("Widget"), init("test.Widget")],
    );
}

/// Malformed-error-file half: the function twin next to a
/// file-wide syntax error stays bare, and the tree carries a
/// literal ERROR node (not just a missing leaf).
#[test]
fn error_file_alias_stays_bare() {
    let src = "class Widget(object):\n    def __init__(self):\n        pass\ndef f():\n    Alias = Widget\n    Alias()\ndef bad():\n    @\n";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let mut stack = vec![tree.root_node()];
    let mut saw_error = false;
    while let Some(node) = stack.pop() {
        if node.kind() == "ERROR" {
            saw_error = true;
            break;
        }
        let mut cursor = tree.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    assert!(saw_error, "fixture must carry a literal ERROR node");
    expect_calls(src, "f", &[plain("Alias")]);
}

/// Proven-alias flips: each alias below proves its class, so
/// the call files the written name beside the class spelling and
/// its initializer.
#[test]
fn proven_alias_call_flips() {
    for (_label, tail, caller, expected) in [
        (
            "P1-function-twin",
            "class Widget(object):\n    def __init__(self):\n        pass\ndef f():\n    Alias = Widget\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
        (
            "P2-mock-chain",
            "from unittest.mock import MagicMock\nclass K(MagicMock):\n    pass\ndef f():\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("K"), init("test.K")],
        ),
        (
            "P3-imported-base",
            "from pkg import Base\nclass K(Base):\n    pass\ndef f():\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("K"), init("test.K")],
        ),
        (
            "P6-closure-route",
            "class Widget:\n    def __init__(self):\n        pass\ndef f():\n    x = Widget\n    def g():\n        x()\n    g()\n",
            "g",
            vec![plain("Widget"), plain("x"), init("test.Widget")],
        ),
        (
            "function-local-route",
            "def f():\n    class B:\n        pass\n    class K(B):\n        pass\n    Alias = K\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("K"), init("test.f.<locals>.K")],
        ),
        (
            "F3a-method-local-alias",
            "class Widget:\n    def __init__(self):\n        pass\nclass K:\n    def m(self):\n        Alias = Widget\n        Alias()\n",
            "m",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
        (
            "clean-guard",
            "class Widget:\n    def __init__(self):\n        pass\ndef f(x):\n    Alias = Widget\n    match x:\n        case _ if y:\n            pass\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
    ] {
        expect_calls(tail, caller, &expected);
    }
}

/// Call-base and default flips: the alias proves beside live
/// call shapes; the module decorator row stays exactly as filed.
#[test]
fn call_base_and_default_flips() {
    let fx = "class Widget:\n    def __init__(self):\n        pass\nclass Gadget:\n    def __init__(self):\n        pass\n";
    for (_label, tail, caller, expected) in [
        (
            "P4-call-base",
            "def mk(v):\n    return v\ndef f():\n    Alias = Widget\n    class K(mk(Alias())):\n        pass\n    Alias()\n    mk(Alias())\n",
            "f",
            vec![plain("Alias"), plain("Widget"), plain("mk"), init("test.Widget")],
        ),
        (
            "default-class",
            "def f():\n    Alias = Widget\n    def g(x=Widget):\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
        (
            "default-alias-exempt",
            "def f():\n    Alias = Widget\n    def g(x=Alias):\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
        (
            "type-bound-class",
            "def f():\n    Alias = Widget\n    def g[T: Widget]():\n        pass\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), init("test.Widget")],
        ),
        (
            "nested-decorator-class",
            "def deco(d):\n    return d\ndef f():\n    Alias = Widget\n    class K:\n        @deco(Widget)\n        def m(self):\n            pass\n    Alias()\n",
            "f",
            vec![plain("Alias"), plain("Widget"), plain("deco"), init("test.Widget")],
        ),
    ] {
        expect_calls(&format!("{fx}{tail}"), caller, &expected);
    }
    // Nested default in g proves through the closure route.
    expect_calls(
        &format!(
            "{fx}def f():\n    Alias = Widget\n    def g(x=Widget):\n        Alias()\n    g(1)\n"
        ),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    // Module decorator row unchanged: still exactly the deco site.
    let (_, dispatch, _) = sites_of_py(&format!(
        "{fx}def deco(d):\n    return d\n@deco(Widget)\nclass M:\n    pass\ndef f():\n    Alias = Widget\n    Alias()\n"
    ));
    let rows: Vec<_> = dispatch
        .iter()
        .filter(|site| site.caller_name.is_empty())
        .collect();
    assert_eq!(rows.len(), 1, "{dispatch:?}");
    assert_eq!(rows[0].member, "deco");
}

/// Timing flips: definition order never matters; the depth
/// boundary proves at 8 and refuses at 9.
#[test]
fn timing_flips() {
    let eight = {
        let mut s = String::from("class Level0:\n    pass\n");
        for i in 1..8 {
            s.push_str(&format!("class Level{i}(Level{}):\n    pass\n", i - 1));
        }
        s
    };
    // Base-first and derived-first orders file the same edges.
    for (_label, src) in [
        (
            "base-first",
            format!("{eight}def f():\n    Alias = Level7\n    Alias()\n"),
        ),
        (
            "derived-first",
            format!("def f():\n    Alias = Level7\n    Alias()\n{eight}"),
        ),
    ] {
        expect_calls(
            &src,
            "f",
            &[plain("Alias"), plain("Level7"), init("test.Level7")],
        );
    }
    // Depth 9 exceeds the budget and stays silent.
    let mut nine = String::from("class Level0:\n    pass\n");
    for i in 1..9 {
        nine.push_str(&format!("class Level{i}(Level{}):\n    pass\n", i - 1));
    }
    expect_calls(
        &format!("{nine}def f():\n    Alias = C8\n    Alias()\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Diamond flip: the shared bases prove once through the
/// diamond.
#[test]
fn diamond_flip() {
    expect_calls(
        "class Alias:\n    pass\nclass B(Alias):\n    pass\nclass C(Alias):\n    pass\nclass Gadget(B, C):\n    pass\ndef f():\n    X = Gadget\n    X()\n",
        "f",
        &[plain("Gadget"), plain("X"), init("test.Gadget")],
    );
}

/// Factory-call module control flips; the call-RHS witness stays bare
/// until only the factory-call weakening runs.
#[test]
fn module_alias_control_and_witness() {
    let pre = "class Widget:\n    def __init__(self):\n        pass\n";
    expect_calls(
        &format!("{pre}x = Widget\ndef g():\n    x()\n"),
        "g",
        &[plain("Widget"), plain("x"), init("test.Widget")],
    );
    expect_calls(
        &format!("{pre}x = Widget()\ndef g():\n    x()\n"),
        "g",
        &[plain("x")],
    );
}

/// Suite-decorator canary: the outer call beside the suite decorator
/// stays bare (the suite-decorator refusal row observes `@Alias()` bare with headers skipped).
#[test]
fn decorator_canary_stays_bare() {
    expect_calls(
        "class Widget:\n    def __init__(self):\n        pass\nclass Gadget:\n    def __init__(self):\n        pass\ndef f():\n    Alias = Widget\n    Alias()\n    class K:\n        @Alias()\n        def m(self):\n            pass\n",
        "f",
        &[plain("Alias")],
    );
}

/// Use-site pin: a lambda-local call reads the parameter,
/// never the enclosing alias.
#[test]
fn use_site_lambda_stays_bare() {
    expect_calls(
        "class Widget:\n    def __init__(self):\n        pass\ndef f():\n    Alias = Widget\n    y = lambda Alias: Alias()\n",
        "f",
        &[plain("Alias")],
    );
}

/// Module function-twin control: a module alias call files the same
/// ModuleBare row before and after (no ledger credit).
#[test]
fn module_alias_control_files_bare() {
    for src in [
        "class Widget(object):\n    def __init__(self):\n        pass\nAlias = Widget\nAlias()\n",
        "class Widget(object):\n    def __init__(self):\n        pass\nWidget()\n",
    ] {
        let (_, dispatch, _) = sites_of_py(src);
        let rows: Vec<_> = dispatch
            .iter()
            .filter(|site| site.caller_name.is_empty())
            .collect();
        assert_eq!(rows.len(), 1, "{dispatch:?}");
        assert_eq!(rows[0].member, "__init__");
    }
}

// Roster silents: type positions, method defaults and
// class suites read but never prove the alias. One test per
// pin; weakening notes in doc lines.

/// A PEP 695 constraint tuple reads the alias in a
/// nested def header. Skipping headers files the pair.
#[test]
fn type_param_constraints() {
    let tail = "def f():\n    Alias = Widget\n    def g[T: (Alias, Gadget)]():\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A PEP 696 default reads the alias, but the grammar
/// predates the syntax, so the file carries a literal ERROR
/// node and stays silent on that alone. The error-file bypass stays masked: bypassing
/// ErrorFile leaves [N2] (the ERROR subtree still holds the
/// read of Alias). FRAGILE: a grammar bump changes this pin's
/// veto (probably to N2) or its outcome — update then.
#[test]
fn pep696_default() {
    let src = format!(
        "{ALIAS_FIXTURE}def f():\n    Alias = Widget\n    def g[T = Alias]():\n        pass\n    Alias()\n"
    );
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(&src, None).unwrap();
    let mut stack = vec![tree.root_node()];
    let mut saw_error = false;
    while let Some(node) = stack.pop() {
        if node.kind() == "ERROR" {
            saw_error = true;
            break;
        }
        let mut cursor = tree.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    assert!(saw_error, "fixture must carry a literal ERROR node");
    expect_calls(&src, "f", &[plain("Alias")]);
}

/// A bound read in a type statement counts as a write
/// (left-side search) and a nested load at once: [Counter,N2].
/// Masked control: skipping headers takes N2 off but Counter stands, so the
/// integration edges never move (stays green with headers skipped) while the lib veto
/// list below goes [Counter] (lib-red). A planned counter narrowing will take the counter
/// half to [N2] on purpose — deferred, recorded.
#[test]
fn type_left_masked() {
    let tail = "def f():\n    Alias = Widget\n    type X[T: Alias] = int\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// An annotation in a typed default reads the alias
/// (the value-only exemption does not cover it). Skipping headers
/// and exempting the whole parameter each file it.
#[test]
fn typed_default_annot() {
    let tail =
        "def f():\n    Alias = Widget\n    def g(x: Alias = Gadget):\n        pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Outer-call positive: the default calls the
/// alias, so f proves and g files the bare call. It stays proving under
/// every new weakening, failing as a positive should.
/// (`g(1)`-call and `x: Alias = Widget()` twins stay silent: the claim
/// pass and the annotation re-veto them.)
#[test]
fn outer_call_positive() {
    let tail = "def f():\n    Alias = Widget\n    def g(x: Widget = Alias()):\n        pass\n    Alias()\n";
    let src = format!("{ALIAS_FIXTURE}{tail}");
    expect_calls(
        &src,
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    expect_calls(&src, "g", &[plain("Alias")]);
}

/// An annotation in a class nested in f reads the
/// alias from a nested scope. Skipping headers files it, staying green where
/// an annotation is not a header position. (A module-level class
/// proving there is correct.)
#[test]
fn class_nested_annot() {
    let tail = "def f():\n    Alias = Widget\n    class K:\n        x: Alias\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A lambda body read inside a comprehension. Skipping lambda subtrees
/// files it; the header-lambda exemption stays green where the twin is safe —
/// no exempt range covers it. The header-skipping rerun files it as well (a bare-identifier
/// lambda body has no children for the body-only scan to read).
#[test]
fn listcomp_lambda() {
    let tail =
        "def f(xs):\n    Alias = Widget\n    ys = [lambda: Alias for _ in xs]\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A default one level down (nested def header) reads
/// the alias. Counting nested-def headers as f's own files
/// it, and the header-skipping rerun files it too (it skips g's header as well).
#[test]
fn one_level_down() {
    let tail =
        "def f():\n    Alias = Widget\n    def h():\n        def g(x=Alias):\n            pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Attribution twin with no outer call — g claims the
/// default call and files it bare; nothing else files anything.
/// The default runs in f, but g claims the call, and g's pass
/// skips sites whose scope is f's body, so g files it bare.
/// (Two levels down, g proves only when it is h's only
/// statement: h's body then spans exactly g's def, and g's pass
/// takes it for its own. That span tie is a recorded defect,
/// not a behavior to pin.) Nothing reds it (counting nested-def headers as f's own stays green).
#[test]
fn attribution_twin() {
    let tail = "def f():\n    Alias = Widget\n    def g(x=Alias()):\n        pass\n";
    let src = format!("{ALIAS_FIXTURE}{tail}");
    let functions = functions_of_py(&src);
    assert_eq!(calls_of(&functions, "g"), &[plain("Alias")]);
    assert!(
        functions
            .iter()
            .all(|(name, calls)| name == "g" || calls.is_empty()),
        "{functions:?}"
    );
}

/// A method default calls the alias (evaluated in the
/// class suite) while f also calls it. Bypassing the suite rejection
/// files the default site, skipping headers files the outer site's N2,
/// and the nested class-suite exemption covers the suite site.
#[test]
fn method_default() {
    let tail = "def f():\n    Alias = Widget\n    class K:\n        def drive(self, x=Alias()):\n            pass\n    Alias()\n";
    let src = format!("{ALIAS_FIXTURE}{tail}");
    expect_calls(&src, "f", &[plain("Alias")]);
    expect_calls(&src, "drive", &[plain("Alias")]);
}

/// Method-default canary: the call-free twin — same shape with a bare
/// default read. Skipping headers and exempting nested class suites file it;
/// bypassing the suite rejection stays green (no suite call to free).
#[test]
fn canary() {
    let tail = "def f():\n    Alias = Widget\n    class K:\n        def m(self, x=Alias):\n            pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A call in a nested class base. The outer site reads
/// through K (not a direct child, so not exempt): [N2]. The
/// base call itself is refused by X2, which returns before the
/// veto helper runs — so bypassing the suite rejection stays masked. Skipping
/// headers or exempting nested class suites files it.
#[test]
fn nested_class_base() {
    let tail =
        "def f():\n    Alias = Widget\n    class O:\n        class K(Alias()):\n            pass\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A comprehension in a class suite, no outer
/// call — f claims the suite call and files it bare.
/// [SuiteReject]. Bypassing the suite rejection files it; skipping headers stays green.
#[test]
fn comp_suite_pin() {
    let tail = "def f():\n    Alias = Widget\n    class K:\n        ys = [y for y in (Alias(),)]\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Suite-comprehension canary: the pin with an outer call beside the suite
/// call. Bypassing the suite rejection files the suite site; skipping headers files
/// the outer site's N2 (with bodies-only on, the class drops out of the boundary
/// set and the suite read goes invisible).
#[test]
fn class_suite_comp_canary() {
    let tail = "def f():\n    Alias = Widget\n    class K:\n        ys = [y for y in (Alias(),)]\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Suite-comprehension positive: the same comprehension at function level
/// proves, failing as a positive should.
#[test]
fn positive() {
    let tail = "def f():\n    Alias = Widget\n    ys = [y for y in (Alias(),)]\n    Alias()\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

// Closing pins: dirty-capture, single-binding and straight-line
// positions, the import re-import, a wrong owner, a non-generic
// base call, the module-suite shadow and the comprehension target.
// One test per check.

/// A walrus in the lambda's own default binds the
/// capture scope. The counter skipping a lambda's own
/// defaults) and bypassing the shared helper each file it. It stays green with
/// lambda headers blinded.
#[test]
fn lambda_own_default() {
    let tail = "def f():\n    Alias = Widget\n    g = lambda x=(Alias := Gadget): x\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// Class-then-import double binding — at runtime Widget
/// is m.Widget, so this guards a wrong target, not just
/// precision. Without the single-binding check this files a row.
#[test]
fn class_then_import() {
    let tail = "from m import Widget\ndef f():\n    Alias = Widget\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A nonlocal k beside h — h files the bare pair while
/// k rebinds the shared name first. Without the straight-line check
/// this files the full (wrong) list.
#[test]
fn nonlocal_k_beside_h() {
    let tail = "def f():\n    Alias = Gadget\n    def h():\n        nonlocal Alias\n        Alias = Widget\n        k()\n        Alias()\n    def k():\n        nonlocal Alias\n        Alias = Gadget\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "h",
        &[plain("Alias"), plain("k")],
    );
}

/// A module-level `global Alias` does nothing at runtime,
/// yet the straight-line check vetoes any global or nonlocal
/// declaration in the capture scope, so the alias files bare.
/// Precision control: without it, the true Widget pair files.
#[test]
fn module_global() {
    let tail = "global Alias\nAlias = Widget\ndef f():\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// f cannot see h's local K, so the dirty-capture check fires (the
/// scope-chain class lookup fails) and the alias files bare.
/// Without it the file-wide class search proves h's K and files
/// the wrong edge `test.h.<locals>.K`. The f2 control records the bare K
/// call in the same test (ordered first so it stays green beside f's red
/// under weakened code). It stays green with pre-capture rebinds counted.
#[test]
fn wrong_owner() {
    let tail2 = "def h():\n    class K:\n        pass\ndef f2():\n    K()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail2}"), "f2", &[plain("K")]);
    let tail = "def h():\n    class K:\n        pass\ndef f():\n    Alias = K\n    Alias()\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A non-generic base call — the only test of X2's
/// non-generic base case (the generic-call-base row is generic, the call-base twin is masked).
/// Only opening the X2 gate files it; it stays green with the suite rejection
/// bypassed, headers skipped, nested class suites exempted, the annotation-call
/// veto dropped, or the type-parameter arms removed.
/// Precision control: the base call does run. (No outer call:
/// f's bare edge comes from the base site itself.)
#[test]
fn non_generic_base_call() {
    let tail = "def f():\n    Alias = Widget\n    class K(Alias()):\n        pass\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// A module-level class shadow — the default reads
/// K.Alias (which is Gadget) while the module alias is Widget. Bypassing the suite rejection,
/// which files the false triple, is the only test of the module-suite
/// case (existing suite-rejection bypasses nest in f).
#[test]
fn module_class_shadow() {
    let tail = "Alias = Widget\nclass K:\n    Alias = Gadget\n    def drive(self, x=Alias()):\n        pass\n";
    expect_calls(
        &format!("{ALIAS_FIXTURE}{tail}"),
        "drive",
        &[plain("Alias")],
    );
}

/// A comprehension target over-counted by the write
/// counter. No single weakening reds it: the comprehension-element UseSite scan and
/// the counter's comprehension-target arm both keep it bare. The witnesses for ignoring
/// comprehension targets are fe_same_scope_overveto and the f row of
/// fe_global_comp_stability. It stays bare without the ancestor walk, with the suite
/// rejection bypassed, or with headers skipped.
#[test]
fn comp_target() {
    let tail = "def f(xs):\n    Alias = Widget\n    ys = [Alias() for Alias in xs]\n";
    expect_calls(&format!("{ALIAS_FIXTURE}{tail}"), "f", &[plain("Alias")]);
}

/// With-target rows: every with-target shape counts as a write, so the
/// alias files bare without with-target counting. It stays bare with match-capture,
/// del, or except-suite counting weakened too.
#[test]
fn with_rows_rebind() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("plain", "def f(cm):\n    Alias = Widget\n    with cm as Alias:\n        pass\n    Alias()\n", "f"),
        ("tuple", "def f(cm):\n    Alias = Widget\n    with cm as (Alias, b):\n        pass\n    Alias()\n", "f"),
        ("list", "def f(cm):\n    Alias = Widget\n    with cm as [Alias, b]:\n        pass\n    Alias()\n", "f"),
        ("second", "def f(cm):\n    Alias = Widget\n    with cm as (b, Alias):\n        pass\n    Alias()\n", "f"),
        ("paren", "def f(cm):\n    Alias = Widget\n    with (cm as Alias):\n        pass\n    Alias()\n", "f"),
        ("paren-target", "def f(cm):\n    Alias = Widget\n    with cm as (Alias):\n        pass\n    Alias()\n", "f"),
        ("tuple-item", "def f(cm):\n    Alias = Widget\n    with (cm as Alias,):\n        pass\n    Alias()\n", "f"),
        ("cond-context", "def f(cm, flag, other):\n    Alias = Widget\n    with cm if flag else other as Alias:\n        pass\n    Alias()\n", "f"),
        ("second-manager", "def f(a, b):\n    Alias = Widget\n    with a as x, b as Alias:\n        pass\n    Alias()\n", "f"),
        ("async", "async def f(cm):\n    Alias = Widget\n    async with cm as Alias:\n        pass\n    Alias()\n", "f"),
        ("nested", "def f(cm):\n    Alias = Widget\n    with cm as Alias:\n        pass\n    def g():\n        Alias()\n    return g\n", "g"),
        ("module-binds", "Alias = Widget\nwith cm as Alias:\n    pass\ndef f():\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Match-capture rows: every capture form counts, so the alias files bare without
/// match-capture counting. It stays bare with with-target, del, or except-suite counting
/// weakened too.
#[test]
fn match_rows_rebind() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("capture", "def f(x):\n    Alias = Widget\n    match x:\n        case Alias:\n            pass\n    Alias()\n", "f"),
        ("as", "def f(x):\n    Alias = Widget\n    match x:\n        case [] as Alias:\n            pass\n    Alias()\n", "f"),
        ("star", "def f(x):\n    Alias = Widget\n    match x:\n        case [*Alias]:\n            pass\n    Alias()\n", "f"),
        ("map", "def f(x):\n    Alias = Widget\n    match x:\n        case {'k': Alias}:\n            pass\n    Alias()\n", "f"),
        ("starstar", "def f(x):\n    Alias = Widget\n    match x:\n        case {'k': 1, **Alias}:\n            pass\n    Alias()\n", "f"),
        ("class-kw", "def f(x):\n    Alias = Widget\n    match x:\n        case Gadget(v=Alias):\n            pass\n    Alias()\n", "f"),
        ("or", "def f(x):\n    Alias = Widget\n    match x:\n        case [Alias] | (Alias, 1):\n            pass\n    Alias()\n", "f"),
        ("seq", "def f(x):\n    Alias = Widget\n    match x:\n        case 1, Alias:\n            pass\n    Alias()\n", "f"),
        ("nested", "def f(x):\n    Alias = Widget\n    match x:\n        case Alias:\n            pass\n    def g():\n        Alias()\n    return g\n", "g"),
        ("module-binds", "Alias = Widget\nmatch v:\n    case Alias:\n        pass\ndef f():\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Del rows: a `del` unbinds the alias, so it files bare without del counting. It stays
/// bare with with-target, match-capture, or except-suite counting weakened too.
#[test]
fn del_rows_unbind() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        (
            "same-scope",
            "def f():\n    Alias = Widget\n    del Alias\n    Alias()\n",
            "f",
        ),
        (
            "module-scope",
            "Alias = Widget\ndel Alias\ndef f():\n    Alias()\n",
            "f",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Except-header reader: the header `as` target counts even with a
/// shadowing body or a wrapped value. Without the except-suite walk the body-shadow row
/// files bare (the walk finds the wrong name there); the cond-value row stays green
/// without it. It stays bare with with-target, match-capture, or del counting
/// weakened too.
#[test]
fn except_header_counts() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("body-shadow", "def f(v, cm):\n    Alias = Widget\n    try:\n        pass\n    except E as Alias:\n        with cm as x:\n            pass\n    Alias()\n"),
        ("cond-value", "def f(v, flag, other):\n    Alias = Widget\n    try:\n        pass\n    except E1 if flag else E2 as Alias:\n        pass\n    Alias()\n"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Single-binding cost rows: a module with/match rebinding the class after
/// the alias files bare through the single-binding check. Without with-target counting the with row files
/// bare, and without match-capture counting the match row files bare.
#[test]
fn r3_with_match_cost() {
    let mut failed = Vec::new();
    for (label, tail) in [
        (
            "with",
            "Alias = Widget\nwith cm as Widget:\n    pass\ndef f():\n    Alias()\n",
        ),
        (
            "match",
            "Alias = Widget\nmatch v:\n    case Widget:\n        pass\ndef f():\n    Alias()\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Over-reach controls: context expressions, attribute and
/// subscript targets, match heads and keyword labels never bind the
/// alias. Each stays TRIPLE; without with-attribute counting four control rows turn
/// red, and without match-head counting the three match-head rows turn red.
#[test]
fn with_match_controls() {
    let triple = [plain("Alias"), plain("Widget"), init("test.Widget")];
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("with-as-x", "def f(cm):\n    Alias = Widget\n    with cm as x:\n        pass\n    Alias()\n", "f"),
        ("with-ctx-is-alias", "def f(cm):\n    Alias = Widget\n    with Alias as x:\n        pass\n    Alias()\n", "f"),
        ("with-ctx-read", "def f(cm):\n    Alias = Widget\n    with Alias:\n        pass\n    Alias()\n", "f"),
        ("with-attr", "def f(cm, v):\n    Alias = Widget\n    with cm as v.Alias:\n        pass\n    Alias()\n", "f"),
        ("with-sub", "def f(cm, xs):\n    Alias = Widget\n    with cm as xs[Alias]:\n        pass\n    Alias()\n", "f"),
        ("case-call", "def f(x):\n    Alias = Widget\n    match x:\n        case Alias():\n            pass\n    Alias()\n", "f"),
        ("case-attr", "def f(x, v):\n    Alias = Widget\n    match x:\n        case v.Alias:\n            pass\n    Alias()\n", "f"),
        ("case-kw", "def f(x):\n    Alias = Widget\n    match x:\n        case Gadget(Alias=1):\n            pass\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != triple {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Del-idiom controls: deleting a different name leaves the
/// alias alone. Both stay TRIPLE; without del right-hand-side counting they turn red.
#[test]
fn del_idiom_controls() {
    let mut failed = Vec::new();
    for (label, tail, caller, want) in [
        ("rename", "class _K:\n    def __init__(self):\n        pass\nK = _K\ndel _K\ndef f():\n    K()\n", "f", vec![plain("K"), plain("_K"), init("test._K")]),
        ("import", "from m import B\nclass K(B):\n    def __init__(self):\n        pass\nAlias = K\ndel B\ndef f():\n    Alias()\n", "f", vec![plain("Alias"), plain("K"), init("test.K")]),
    ] {
        let functions = functions_of_py(tail);
        let got = calls_of(&functions, caller);
        if got != want {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope shadow rows: a bind in g hides f's alias for g's uses.
/// Without the own-scope-write veto these turn red (late checking reds these plus
/// the late rows). They stay bare with parameter shadowing, comprehension shadowing,
/// or store shadowing weakened too.
#[test]
fn shadow_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("for", "def f(xs):\n    Alias = Widget\n    def g():\n        for Alias in xs:\n            pass\n        Alias()\n    return g\n"),
        ("walrus", "def f(v):\n    Alias = Widget\n    def g():\n        y = (Alias := v)\n        Alias()\n    return g\n"),
        ("except", "def f(v):\n    Alias = Widget\n    def g():\n        try:\n            pass\n        except E as Alias:\n            pass\n        Alias()\n    return g\n"),
        ("import", "def f():\n    Alias = Widget\n    def g():\n        import m as Alias\n        Alias()\n    return g\n"),
        ("tuple", "def f(t):\n    Alias = Widget\n    def g():\n        Alias, b = t\n        Alias()\n    return g\n"),
        ("with", "def f(cm):\n    Alias = Widget\n    def g():\n        with cm as Alias:\n            pass\n        Alias()\n    return g\n"),
        ("with-tuple", "def f(cm):\n    Alias = Widget\n    def g():\n        with cm as (Alias, b):\n            pass\n        Alias()\n    return g\n"),
        ("match", "def f(x):\n    Alias = Widget\n    def g():\n        match x:\n            case Alias:\n                pass\n        Alias()\n    return g\n"),
        ("aug", "def f(v):\n    Alias = Widget\n    def g():\n        Alias += v\n        Alias()\n    return g\n"),
        ("annot", "def f():\n    Alias = Widget\n    def g():\n        Alias: int\n        Alias()\n    return g\n"),
        ("del", "def f():\n    Alias = Widget\n    def g():\n        del Alias\n        Alias()\n    return g\n"),
        ("def", "def f():\n    Alias = Widget\n    def g():\n        def Alias():\n            pass\n        Alias()\n    return g\n"),
        ("star-tuple", "def f(t):\n    Alias = Widget\n    def g():\n        *Alias, b = t\n        Alias()\n    return g\n"),
        ("for-tuple", "def f(xs):\n    Alias = Widget\n    def g():\n        for Alias, b in xs:\n            pass\n        Alias()\n    return g\n"),
        ("comp-walrus", "def f(xs, v):\n    Alias = Widget\n    def g():\n        ys = [(Alias := v) for _ in xs]\n        Alias()\n    return g\n"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "g");
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope local class: a class suite in g binds Alias there, so the use
/// resolves to the local class with its own constructor edge.
/// Without the own-scope-write veto it falls back to f's Widget triple.
#[test]
fn shadow_local_class() {
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g():\n        class Alias:\n            pass\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias"), init("test.f.<locals>.g.<locals>.Alias")],
    );
}

/// Own-scope double-write threshold: two own writes veto where one
/// suffices. Files bare; without the own-scope-write veto it turns red, and without
/// it on exactly one write (a `== 1` slip) it turns red too, while late checking
/// stays green.
#[test]
fn double_write_threshold() {
    expect_calls(
        &alias_src("def f(xs):\n    Alias = Widget\n    def g():\n        Alias()\n        for Alias in xs:\n            pass\n        del Alias\n    return g\n"),
        "g",
        &[plain("Alias")],
    );
}

/// Own-scope late binders: a write after the use still hides the alias,
/// including through parentheses. The two-write shape has its own
/// threshold pin below. Without the own-scope-write veto, without late checking, or
/// without paren-aug unwrapping (paren-aug row), they turn red.
#[test]
fn late_binders_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("g-for-after", "def f(xs):\n    Alias = Widget\n    def g():\n        Alias()\n        for Alias in xs:\n            pass\n    return g\n", "g"),
        ("g-aug-after", "def f(v):\n    Alias = Widget\n    def g():\n        Alias()\n        Alias += v\n    return g\n", "g"),
        ("g-paren-aug", "def f(v):\n    Alias = Widget\n    def g():\n        Alias()\n        (Alias) += v\n    return g\n", "g"),
        ("g-with-after", "def f(cm):\n    Alias = Widget\n    def g():\n        Alias()\n        with cm as Alias:\n            pass\n    return g\n", "g"),
        ("g-del-after", "def f():\n    Alias = Widget\n    def g():\n        Alias()\n        del Alias\n    return g\n", "g"),
        ("f-for-after", "Alias = Widget\ndef f(xs):\n    Alias()\n    for Alias in xs:\n        pass\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Parameter-shadow rows: every parameter form shadows.
/// Without parameter shadowing (plain or splat forms) the rows turn red, while
/// weakened default handling stays green here.
#[test]
fn param_rows_shadow() {
    let mut failed = Vec::new();
    for (label, tail) in [
        (
            "default",
            "def f():\n    Alias = Widget\n    def g(Alias=None):\n        Alias()\n    return g\n",
        ),
        (
            "annot",
            "def f():\n    Alias = Widget\n    def g(Alias: int):\n        Alias()\n    return g\n",
        ),
        (
            "annot-default",
            "def f():\n    Alias = Widget\n    def g(Alias: int = 0):\n        Alias()\n    return g\n",
        ),
        (
            "star",
            "def f():\n    Alias = Widget\n    def g(*Alias):\n        Alias()\n    return g\n",
        ),
        (
            "starstar",
            "def f():\n    Alias = Widget\n    def g(**Alias):\n        Alias()\n    return g\n",
        ),
        (
            "lambda-default",
            "def f():\n    Alias = Widget\n    def g():\n        cb = lambda Alias=None: Alias()\n    return g\n",
        ),
        (
            "typed-star",
            "def f():\n    Alias = Widget\n    def g(*Alias: int):\n        Alias()\n    return g\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "g");
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope shadow controls: reads after a comprehension, nonlocal,
/// default and annotation reads, attribute and augmented stores,
/// suite binds, lambda parameters and match heads keep the outer
/// alias. Each stays TRIPLE; without comprehension shadowing (comp rows), store
/// shadowing (store rows), weakened default handling (default rows), type-parameter
/// shadowing (type row), body-walrus shadowing (body walrus row), or aug-store target
/// binding (aug store rows), the matching control turns red, while without early
/// checking every row turns red.
#[test]
fn shadow_controls() {
    let triple = [plain("Alias"), plain("Widget"), init("test.Widget")];
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("comp-after", "def f(xs):\n    Alias = Widget\n    def g():\n        ys = [x for Alias in xs]\n        Alias()\n    return g\n", "g"),
        ("nonlocal", "def f():\n    Alias = Widget\n    def g():\n        nonlocal Alias\n        Alias()\n    return g\n", "g"),
        ("default-read", "def f():\n    Alias = Widget\n    def g(x=Alias):\n        Alias()\n    return g\n", "g"),
        ("annot-read", "def f():\n    Alias = Widget\n    def g(x: Alias):\n        Alias()\n    return g\n", "g"),
        ("attr-store", "def f(v):\n    Alias = Widget\n    def g():\n        v.Alias = 1\n        Alias()\n    return g\n", "g"),
        ("sub-store", "def f(xs):\n    Alias = Widget\n    def g():\n        xs[Alias] = 1\n        Alias()\n    return g\n", "g"),
        ("aug-attr", "def f(v):\n    Alias = Widget\n    def g():\n        v.Alias += 1\n        Alias()\n    return g\n", "g"),
        ("aug-paren-attr", "def f(v):\n    Alias = Widget\n    def g():\n        (v.Alias) += 1\n        Alias()\n    return g\n", "g"),
        ("aug-paren-sub", "def f(xs):\n    Alias = Widget\n    def g():\n        (xs[Alias]) += 1\n        Alias()\n    return g\n", "g"),
        ("class-suite", "def f():\n    Alias = Widget\n    def g():\n        class K:\n            Alias = 1\n        Alias()\n    return g\n", "g"),
        ("inner-h", "def f():\n    Alias = Widget\n    def g():\n        def h():\n            Alias = 1\n        Alias()\n    return g\n", "g"),
        ("lambda-param", "def f():\n    Alias = Widget\n    def g():\n        cb = lambda Alias=None: Alias\n        Alias()\n    return g\n", "g"),
        ("case-call", "def f(x):\n    Alias = Widget\n    def g():\n        match x:\n            case Alias():\n                pass\n        Alias()\n    return g\n", "g"),
        ("case-attr", "def f(x, v):\n    Alias = Widget\n    def g():\n        match x:\n            case v.Alias:\n                pass\n        Alias()\n    return g\n", "g"),
        ("case-kw", "def f(x):\n    Alias = Widget\n    def g():\n        match x:\n            case Gadget(Alias=1):\n                pass\n        Alias()\n    return g\n", "g"),
        ("lambda-body", "def f(v):\n    Alias = Widget\n    def g():\n        cb = lambda: (Alias := v)\n        Alias()\n    return g\n", "g"),
        ("type-use", "def f():\n    Alias = Widget\n    def g():\n        type T[Alias] = Alias\n        Alias()\n", "g"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != triple {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

#[test]
fn module_family_hides_alias() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("for", "Alias = Widget\ndef f(xs):\n    for Alias in xs:\n        pass\n    Alias()\n"),
        ("walrus", "Alias = Widget\ndef f(v):\n    y = (Alias := v)\n    Alias()\n"),
        ("with", "Alias = Widget\ndef f(cm):\n    with cm as Alias:\n        pass\n    Alias()\n"),
        ("match", "Alias = Widget\ndef f(x):\n    match x:\n        case Alias:\n            pass\n    Alias()\n"),
        ("tuple", "Alias = Widget\ndef f(t):\n    Alias, b = t\n    Alias()\n"),
        ("import", "Alias = Widget\ndef f():\n    import m as Alias\n    Alias()\n"),
        ("except", "Alias = Widget\ndef f(v):\n    try:\n        pass\n    except E as Alias:\n        pass\n    Alias()\n"),
        ("except-star", "Alias = Widget\ndef f(v):\n    try:\n        pass\n    except* E as Alias:\n        pass\n    Alias()\n"),
        ("aug", "Alias = Widget\ndef f(v):\n    Alias += v\n    Alias()\n"),
        ("paren-aug", "Alias = Widget\ndef f(v):\n    (Alias) += v\n    Alias()\n"),
        ("annot", "Alias = Widget\ndef f():\n    Alias: int\n    Alias()\n"),
        ("def", "Alias = Widget\ndef f():\n    def Alias():\n        pass\n    Alias()\n"),
        ("del", "Alias = Widget\ndef f():\n    del Alias\n    Alias()\n"),
        ("comp-walrus", "Alias = Widget\ndef f(xs, v):\n    ys = [(Alias := v) for _ in xs]\n    Alias()\n"),
        ("default-param", "Alias = Widget\ndef f(Alias=None):\n    Alias()\n"),
        ("annot-param", "Alias = Widget\ndef f(Alias: int):\n    Alias()\n"),
        ("method", "Alias = Widget\nclass K:\n    def mm(self, xs):\n        for Alias in xs:\n            pass\n        Alias()\n"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, if label == "method" { "mm" } else { "f" });
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope module controls: comprehension-after reads and plain method
/// reads keep the module alias. Each stays TRIPLE; without comprehension shadowing
/// the comp rows turn red.
#[test]
fn module_controls() {
    let triple = [plain("Alias"), plain("Widget"), init("test.Widget")];
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        (
            "comp-after",
            "Alias = Widget\ndef f(xs):\n    ys = [x for Alias in xs]\n    Alias()\n",
            "f",
        ),
        (
            "genexp-after",
            "Alias = Widget\ndef f(xs):\n    ys = (x for Alias in xs)\n    Alias()\n",
            "f",
        ),
        (
            "method-read",
            "Alias = Widget\nclass K:\n    def mm(self):\n        Alias()\n",
            "mm",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != triple {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope del variants: tuple/list deletes and except-star bind the
/// name. Without del counting the del rows turn red; without the except-suite walk
/// they stay green here.
#[test]
fn del_except_variants() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("del-tuple", "def f(t):\n    Alias = Widget\n    del Alias, b\n    Alias()\n", "f"),
        ("del-paren", "def f(t):\n    Alias = Widget\n    del (Alias, b)\n    Alias()\n", "f"),
        ("del-list", "def f(t):\n    Alias = Widget\n    del [Alias]\n    Alias()\n", "f"),
        ("except-star", "def f(v):\n    Alias = Widget\n    try:\n        pass\n    except* E as Alias:\n        pass\n    Alias()\n", "f"),
        ("except-tuple", "def f(v):\n    Alias = Widget\n    try:\n        pass\n    except (E1, E2) as Alias:\n        pass\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Del-attribute controls: deleting a field or element leaves
/// the alias alone. Each stays TRIPLE; deleting any name turns them red.
#[test]
fn del_attr_controls() {
    let triple = [plain("Alias"), plain("Widget"), init("test.Widget")];
    let mut failed = Vec::new();
    for (label, tail) in [
        (
            "del-attr",
            "def f(v):\n    Alias = Widget\n    del Alias.x\n    Alias()\n",
        ),
        (
            "del-sub",
            "def f(v):\n    Alias = Widget\n    del Alias[0]\n    Alias()\n",
        ),
        (
            "del-sub-key",
            "def f(v):\n    Alias = Widget\n    del v[Alias]\n    Alias()\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != triple {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Own-scope module-except-def control: g's own with-target is g-local,
/// so f still reads the module alias. Stays TRIPLE; without the except-suite walk
/// it turns red. A second shape binds the header
/// `as` over a nested `as` in the handler and files bare: only the
/// header target counts.
#[test]
fn module_except_def_control() {
    expect_calls(
        &alias_src("Alias = Widget\ntry:\n    pass\nexcept E:\n    def g(cm):\n        with cm as Alias:\n            pass\ndef f():\n    Alias()\n"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    expect_calls(
        &alias_src("Alias = Widget\ndef f(cm):\n    try:\n        pass\n    except E as Alias:\n        with cm as x:\n            Alias()\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Lambda-guard pair: a header walrus shadows, a body walrus
/// does not, and a default use reads the outer alias. The
/// header-walrus row files bare; the body-walrus row stays
/// TRIPLE (without body-walrus shadowing it turns red); the
/// default-use row stays TRIPLE (without the lambda-header default read it turns
/// red). Without the own-scope-write veto the header-walrus row turns red.
#[test]
fn lambda_guard_pair() {
    expect_calls(
        &alias_src("def f(v):\n    Alias = Widget\n    def g():\n        cb = lambda x=(Alias := v): x\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src("def f(v):\n    Alias = Widget\n    def g():\n        cb = lambda: (Alias := v)\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g():\n        cb = lambda Alias=Alias(): 0\n    return g\n",
        ),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Type-guard pair: an alias's own name shadows, its type
/// parameters do not. The bind row files bare; the use row stays
/// TRIPLE (without type-parameter shadowing it turns red).
#[test]
fn type_guard_pair() {
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g():\n        type Alias[T] = T\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g():\n        type T[Alias] = Alias\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Nearer-Gadget control: a nearer plain alias proves through the
/// same frame. Stays TRIPLE; without early checking it turns red.
#[test]
fn nearer_d_control() {
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g():\n        Alias = Gadget\n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias"), plain("Gadget"), init("test.Gadget")],
    );
}

/// Def-type-parameter pin: a function type parameter shadows
/// the alias through the whole body, while a class type parameter
/// never leaks into the enclosing scope. Every def row files bare
/// except the bound-read `[T: Alias]` row (without type-parameter shadowing
/// the bare rows turn red); the class, nested-h and bound rows stay
/// TRIPLE.
#[test]
fn def_type_param_shadows() {
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g[Alias]():\n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g[Alias: int]():\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g[*Alias](): \n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g[**Alias]():\n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g[T, Alias]():\n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g():\n        class K[Alias]:\n            pass\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    expect_calls(
        &alias_src("def f():\n    Alias = Widget\n    def g():\n        def h[Alias]():\n            pass\n        Alias()\n    return g\n"),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
    expect_calls(
        &alias_src(
            "def f():\n    Alias = Widget\n    def g[T: Alias]():\n        Alias()\n    return g\n",
        ),
        "g",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// A `global` use jumps past a function-local rebinding straight
/// to the module binding, which the rebinding never touches, so the
/// true triple files. With the skip flag never set, this files bare
/// here again.
#[test]
fn global_skip_past_with_rebinding() {
    expect_calls(
        &alias_src("Alias = Widget\ndef f(cm):\n    with cm as Alias:\n        pass\n    def h():\n        global Alias\n        Alias()\n"),
        "h",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Class-name with rows: rebinding the class name through `with` breaks the
/// proof — the alias no longer proves the class. A `with` target is
/// function-local, so the alias reads the rebound name or raises.
/// Without the with-arm walk every row files triple; without the whole with
/// statement they stay bare.
#[test]
fn fd_with_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("with", "def f(cm):\n    with cm as Widget:\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("with-after", "def f(cm):\n    Alias = Widget\n    with cm as Widget:\n        pass\n    Alias()\n", "f"),
        ("with-tuple", "def f(cm):\n    with cm as (Widget, x):\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("async-with", "async def f(cm):\n    async with cm as Widget:\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("outer", "def f(cm):\n    x = 1\n    with cm as Widget:\n        pass\n    def g():\n        Alias = Widget\n        Alias()\n    return g\n", "g"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name with controls: reads of the class in the header, and binds
/// pruned inside a nested def, never break the proof. Without the whole with
/// statement the nested row files bare.
#[test]
fn fd_with_controls() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("context-read", "def f(cm):\n    with Widget as x:\n        pass\n    Alias = Widget\n    Alias()\n"),
        ("read-attr", "def f(cm):\n    with cm as Widget.x:\n        pass\n    Alias = Widget\n    Alias()\n"),
        ("read-subscript", "def f(cm):\n    with cm as v[Widget]:\n        pass\n    Alias = Widget\n    Alias()\n"),
        ("nested", "def f(cm):\n    with Widget as x:\n        def g():\n            with cm as Widget:\n                pass\n    Alias = Widget\n    Alias()\n"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name except rows: `except E as Widget` rebinds the class name, so the
/// alias no longer proves the class. The with-body row pins the
/// suite walk beside the header. Without the except-arm walk every row files
/// triple; with only the suite walk the with-body row files triple.
#[test]
fn fd_except_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("except", "def f(v):\n    try:\n        pass\n    except E as Widget:\n        with v as x:\n            pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("except-star", "def f(v):\n    try:\n        pass\n    except* E as Widget:\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("outer", "def f(v):\n    x = 1\n    try:\n        pass\n    except E as Widget:\n        pass\n    def g():\n        Alias = Widget\n        Alias()\n    return g\n", "g"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name except control: matching ON the class reads it; only `as Widget`
/// binds. Stays triple.
#[test]
fn fd_except_controls() {
    expect_calls(
        &alias_src("def f(v):\n    try:\n        pass\n    except Widget as e:\n        pass\n    Alias = Widget\n    Alias()\n"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Class-name match rows: a capture or as-pattern for the class name rebinds
/// it, so the alias no longer proves the class. Without the match-arm walk every
/// row files triple; without the whole match statement they stay bare.
#[test]
fn fd_match_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("case", "def f(x):\n    match x:\n        case Widget:\n            pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("case-as", "def f(x):\n    match x:\n        case [y] as Widget:\n            pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("outer", "def f(x):\n    y = 1\n    match x:\n        case Widget:\n            pass\n    def g():\n        Alias = Widget\n        Alias()\n    return g\n", "g"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name match controls: class patterns, dotted paths, keyword labels
/// and the subject read the class; none bind it. Without the whole match statement
/// the subject row files bare.
#[test]
fn fd_match_controls() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("class-pattern", "def f(x):\n    match x:\n        case Widget():\n            pass\n    Alias = Widget\n    Alias()\n"),
        ("dotted", "def f(x):\n    match x:\n        case m.Widget:\n            pass\n    Alias = Widget\n    Alias()\n"),
        ("keyword", "def f(x):\n    match x:\n        case Gadget(Widget=1):\n            pass\n    Alias = Widget\n    Alias()\n"),
        ("subject", "def f(x):\n    match Widget:\n        case 1:\n            pass\n    Alias = Widget\n    Alias()\n"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name del rows: deleting the class name unbinds it, so the proof
/// breaks — the alias no longer proves the class. Without the del-arm walk every
/// row files triple.
#[test]
fn fd_del_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail) in [
        (
            "del",
            "def f():\n    Alias = Widget\n    del Widget\n    Alias()\n",
        ),
        (
            "del-list",
            "def f(t):\n    Alias = Widget\n    del [Widget]\n    Alias()\n",
        ),
        (
            "del-tuple",
            "def f(t):\n    Alias = Widget\n    del t, Widget\n    Alias()\n",
        ),
        (
            "del-paren",
            "def f(t):\n    Alias = Widget\n    del (Widget, t)\n    Alias()\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name del controls: a module-scope delete never walks rule 4, and
/// attribute/subscript deletes bind nothing. Stay triple.
#[test]
fn fd_del_controls() {
    let mut failed = Vec::new();
    for (label, tail) in [
        (
            "module-del",
            "Alias = Widget\ndel Widget\ndef f():\n    Alias()\n",
        ),
        (
            "del-attr",
            "def f(v):\n    del Widget.x\n    Alias = Widget\n    Alias()\n",
        ),
        (
            "del-subscript",
            "def f(v):\n    del v[Widget]\n    Alias = Widget\n    Alias()\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name for-before regression: a loop target for the class name ahead
/// of the alias keeps the proof broken in both scopes — function
/// scope through the rule-4 for-arm, module scope through rule 3. Stay bare;
/// no class-name arm touches them.
#[test]
fn fd_for_before_regression() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        (
            "function",
            "def f(xs):\n    for Widget in xs:\n        pass\n    Alias = Widget\n    Alias()\n",
            "f",
        ),
        (
            "module",
            "for Widget in xs:\n    pass\nAlias = Widget\ndef f():\n    Alias()\n",
            "f",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Standalone single-local class: with no module Widget anywhere, rule 3
/// counts exactly the local class and the alias proves. Stays triple.
#[test]
fn fd_single_local_class_proves() {
    expect_calls(
        "def f():\n    class Widget:\n        pass\n    Alias = Widget\n    Alias()\n",
        "f",
        &[
            plain("Alias"),
            plain("Widget"),
            init("test.f.<locals>.Widget"),
        ],
    );
}

/// Own-class del cost: deleting the function's own class after saving it in an
/// alias drops that constructor edge — A still holds the class at
/// runtime, so this bare is a declared loss. Without the del-arm walk it files triple.
#[test]
fn fd_single_local_del_cost() {
    expect_calls(
        "def f():\n    class Widget:\n        pass\n    Alias = Widget\n    del Widget\n    Alias()\n",
        "f",
        &[plain("Alias")],
    );
}

/// Class-name param rows: a parameter named for the class shadows it, so the
/// alias no longer proves the class — in every parameter form.
/// With the direct-identifier recognizer restored, every row but the plain one
/// files triple.
#[test]
fn fd_param_rows_hide_alias() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("plain", "def f(Widget):\n    Alias = Widget\n    Alias()\n", "f"),
        ("default", "def f(Widget=None):\n    Alias = Widget\n    Alias()\n", "f"),
        ("typed", "def f(Widget: int):\n    Alias = Widget\n    Alias()\n", "f"),
        ("splat", "def f(*Widget):\n    Alias = Widget\n    Alias()\n", "f"),
        ("dict-splat", "def f(**Widget):\n    Alias = Widget\n    Alias()\n", "f"),
        (
            "typed-default",
            "def f(Widget: int = 0):\n    Alias = Widget\n    Alias()\n",
            "f",
        ),
        ("kw-only", "def f(*, Widget=None):\n    Alias = Widget\n    Alias()\n", "f"),
        (
            "outer",
            "def f(Widget=None):\n    x = 1\n    def g():\n        Alias = Widget\n        Alias()\n    return g\n",
            "g",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Class-name param controls: defaults and annotations read the class but
/// bind nothing, and a nested scope's parameters bind there, not
/// here. Stay triple. Without the whole-subtree default read the default and
/// annotation rows file bare, and weakened shared-helper default handling files
/// them bare too.
#[test]
fn fd_param_controls() {
    let mut failed = Vec::new();
    for (label, tail) in [
        ("default-read", "def f(x=Widget):\n    Alias = Widget\n    Alias()\n"),
        ("annotation-read", "def f(x: Widget):\n    Alias = Widget\n    Alias()\n"),
        (
            "nested-def-param",
            "def f():\n    x = 1\n    def g(Widget):\n        pass\n    Alias = Widget\n    Alias()\n",
        ),
        (
            "lambda-param",
            "def f():\n    h = lambda Widget: Widget\n    Alias = Widget\n    Alias()\n",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, "f");
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Seed recovery: the walk seeds at the alias assignment, so a
/// nested function written first in the body no longer reads as the
/// enclosing scope — its parameters and binder targets bind there,
/// not here. All four rows prove. With the old block-start seed restored, every
/// row files bare.
#[test]
fn fd_nested_first_position_pins() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("def-param", "def f():\n    def g(Widget=None):\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("nested-with", "def f(cm):\n    def g():\n        with cm as Widget:\n            pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("def-plain", "def f():\n    def g(Widget):\n        pass\n    Alias = Widget\n    Alias()\n", "f"),
        ("def-assign", "def f():\n    def g():\n        Widget = 1\n    Alias = Widget\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Seed outward step: where the capture function itself is the first
/// statement of an outer function that binds the class, the outward
/// walk still vetoes. Stays bare. With the direct-identifier recognizer it files
/// triple; it stays bare under the old seed, which only moves it.
#[test]
fn fd_nested_outward_first_stays_bare() {
    expect_calls(
        &alias_src(
            "def outer(Widget=None):\n    def f():\n        Alias = Widget\n        Alias()\n    return f\n",
        ),
        "f",
        &[plain("Alias")],
    );
}

/// Global-writer rows: a function or class that declares `global Alias`
/// and writes Alias counts as a module write, called or not — the alias
/// no longer proves the module. Without the global-declaration term every row
/// files triple.
#[test]
fn fc_global_writer_rows() {
    let mut failed = Vec::new();
    for (label, tail, caller, bare) in [
        ("h-writer", "Alias = Widget\ndef h():\n    global Alias\n    Alias = Gadget\ndef f():\n    Alias()\n", "f", vec![plain("Alias")]),
        ("f-writer", "Alias = Widget\ndef f():\n    global Alias\n    Alias = Gadget\n    Alias()\n", "f", vec![plain("Alias")]),
        ("f-for", "Alias = Widget\ndef f(xs):\n    global Alias\n    for Alias in xs:\n        pass\n    Alias()\n", "f", vec![plain("Alias")]),
        ("nested-h", "Alias = Widget\ndef f():\n    def h():\n        global Alias\n        Alias = Gadget\n    h()\n    Alias()\n", "f", vec![plain("Alias"), plain("h")]),
        ("comp-walrus", "Alias = Widget\ndef h():\n    global Alias\n    ys = [(Alias := Gadget) for _ in xs]\nh()\ndef f():\n    Alias()\n", "f", vec![plain("Alias")]),
        ("global-del", "Alias = Widget\ndef h():\n    global Alias\n    del Alias\nh()\ndef f():\n    Alias()\n", "f", vec![plain("Alias")]),
        ("read-only-beside-writer", "Alias = Widget\ndef f():\n    global Alias\n    Alias()\ndef h():\n    global Alias\n    Alias = Gadget\n    h()\n", "f", vec![plain("Alias")]),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != bare.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Global-writer class rows: a class scope that declares `global Alias`
/// counts like a function scope, and so does each method
/// individually. Without the global-declaration term both rows file triple;
/// with classes never declaring, only the suite row files triple.
#[test]
fn fc_class_writer_rows() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("suite", "Alias = Widget\nclass K:\n    global Alias\n    Alias = Gadget\ndef f():\n    Alias()\n", "f"),
        ("method", "Alias = Widget\nclass K:\n    def m(self):\n        global Alias\n        Alias = Gadget\nK().m()\ndef f():\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Global-writer controls: reads under `global` bind nothing, a local write
/// beside a declaring nested scope stays local, a nested `def Alias`
/// binds its own function, and a class without a declaration binds
/// its own namespace. Stay triple. With a bare declaration counting, the first
/// three triple rows file bare; with the declares-test unpruned, the prune and
/// pass-through rows file bare.
#[test]
fn fc_global_controls() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("read-only", "Alias = Widget\ndef f():\n    global Alias\n    Alias()\n", "f"),
        ("prune", "Alias = Widget\ndef f():\n    Alias = 1\n    def h():\n        global Alias\ndef k():\n    Alias()\n", "k"),
        ("pass-through", "Alias = Widget\ndef f():\n    def Alias():\n        pass\n    def h():\n        global Alias\ndef k():\n    Alias()\n", "k"),
        ("class-local", "Alias = Widget\nclass K:\n    Alias = Gadget\ndef f():\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Global-writer cost: a provably dead write through `global` still counts —
/// flow-insensitive counting cannot see `if False`. Files bare as
/// a declared loss. Without the global-declaration term it files triple.
#[test]
fn fc_dead_code_cost() {
    expect_calls(
        &alias_src("Alias = Widget\ndef h():\n    global Alias\n    if False:\n        Alias = Gadget\n    h()\ndef f():\n    Alias()\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Global-writer cost: an attribute store through `global` counts, inheriting
/// the module counter's conservatism (the same store at module
/// scope already files bare). Files bare as a declared loss, and a
/// later target_binds fix flips it visibly. Without the global-declaration term it
/// files triple.
#[test]
fn fc_attr_store_cost() {
    expect_calls(
        &alias_src("Alias = Widget\ndef h():\n    global Alias\n    Alias.x = 1\n    h()\ndef f():\n    Alias()\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Global-writer scope controls: the global-writers term fires only for a
/// module capture, and each declaring scope counts only its own
/// body with deeper scopes opaque. A nested writer under a
/// function capture, and a write inside a deeper scope of a
/// declaring body, never reach the module counter. Stay triple.
/// A term without the module gate turns the
/// first row bare; declaring bodies counted with the nested flag off
/// turn the fourth row bare, where the
/// method declares nonlocal into an enclosing function local
/// and only the relaxed flag descends into it. The second and
/// third rows pin the same prune for plain deeper scopes,
/// which neither flag setting descends into.
/// Del ends the alias proof but takes nothing from readers, so without the delegate
/// counting right-hand-side readers only the global-del row turns; the writer rows
/// cover that.
#[test]
fn fc_global_scope_controls() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        ("fn-capture", "def f():\n    Alias = Widget\n    def h():\n        global Alias\n        Alias = Gadget\n    Alias()\n", "f"),
        ("deeper-local", "Alias = Widget\ndef h():\n    global Alias\n    def k():\n        Alias = Gadget\ndef f():\n    Alias()\n", "f"),
        ("class-deeper", "Alias = Widget\nclass K:\n    global Alias\n    def m(self):\n        Alias = Gadget\ndef f():\n    Alias()\n", "f"),
        ("class-nonlocal", "Alias = Widget\ndef g():\n    Alias = 0\n    class K:\n        global Alias\n        def m(self):\n            nonlocal Alias\n            Alias = Gadget\n    K().m()\n    return K\ng()\ndef f():\n    Alias()\n", "f"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias"), plain("Widget"), init("test.Widget")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Comprehension-element rows: a call in a comprehension's element reads
/// that comprehension's own loop variable, never an outer alias.
/// Without the sibling scan every row files triple.
#[test]
fn fe_comp_element_rows() {
    let mut failed = Vec::new();
    for (label, tail, caller, want) in [
        (
            "lambda-comp",
            "Alias = Widget\ndef f():\n    return lambda: [Alias() for Alias in xs]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "comp-in-g",
            "Alias = Widget\ndef g():\n    return [Alias() for Alias in xs]\ndef f():\n    Alias()\n",
            "g",
            vec![plain("Alias")],
        ),
        (
            "comp-in-f",
            "Alias = Widget\ndef f():\n    return [Alias() for Alias in xs]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "second-clause",
            "Alias = Widget\ndef f():\n    return [Alias() for x in xs for Alias in ys]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "dict-comp",
            "Alias = Widget\ndef f():\n    return {k: Alias() for Alias in xs}\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "set-comp",
            "Alias = Widget\ndef f():\n    return {Alias() for Alias in xs}\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "genexp",
            "Alias = Widget\ndef f():\n    return list(Alias() for Alias in xs)\n",
            "f",
            vec![plain("Alias"), plain("list")],
        ),
        (
            "if-clause",
            "Alias = Widget\ndef f():\n    return [x for Alias in xs if Alias()]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "inner-nested",
            "Alias = Widget\ndef f():\n    return [[Alias() for Alias in ys] for x in xs]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "second-use-iter",
            "Alias = Widget\ndef f():\n    return [x for Alias in xs for x in Alias()]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "lambda-in-comp",
            "Alias = Widget\ndef f():\n    return [lambda: Alias() for Alias in xs]\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "lambda-default-comp",
            "Alias = Widget\ndef f():\n    return lambda x=[Alias() for Alias in xs]: x\n",
            "f",
            vec![plain("Alias")],
        ),
        (
            "default-comp",
            "Alias = Widget\ndef g(x=[Alias() for Alias in xs]):\n    pass\n",
            "g",
            vec![plain("Alias")],
        ),
        (
            "late-iterable",
            "Alias = Widget\ndef f():\n    return [x for x in xs for y in (Alias() if x else (None,)) for Alias in zs]\n",
            "f",
            vec![plain("Alias")],
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != want.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Comprehension nested-outer: the inner iterable reads the outer loop
/// variable, bound before the inner comprehension runs. With the leftmost
/// `continue` turned into `return false`, it files triple.
#[test]
fn fe_nested_outer() {
    expect_calls(
        &alias_src(
            "Alias = Widget\ndef g():\n    return [[y for y in Alias()] for Alias in xs]\ndef f():\n    Alias()\n",
        ),
        "g",
        &[plain("Alias")],
    );
}

/// Global-comprehension stability: the comprehension use never reaches
/// module capture, so both callers stay bare for every element shape. Without the
/// global-declaration term the f row files triple; g stays bare
/// through the UseSite veto.
#[test]
fn fe_global_comp_stability() {
    let mut failed = Vec::new();
    for (label, tail, caller) in [
        (
            "g",
            "Alias = Widget\ndef g():\n    global Alias\n    return [Alias() for Alias in xs]\ndef f():\n    Alias()\n",
            "g",
        ),
        (
            "f",
            "Alias = Widget\ndef g():\n    global Alias\n    return [Alias() for Alias in xs]\ndef f():\n    Alias()\n",
            "f",
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != [plain("Alias")] {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Same-scope over-veto: the counter counts a comprehension
/// target that stays local, so the alias files bare. Deferred
/// like own-iter. With the counter ignoring comprehension targets, the true triple files.
#[test]
fn fe_same_scope_overveto() {
    expect_calls(
        &alias_src("def f(xs):\n    Alias = Widget\n    ys = [x for Alias in xs]\n    Alias()\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Own-iterable over-veto: the ancestor own-clause hit keeps the
/// leftmost-iterable use bare. Deferred; the F-e scan skips that
/// iterable too. Without the ancestor walk the triple files.
#[test]
fn fe_own_iter_overveto() {
    expect_calls(
        &alias_src("Alias = Widget\ndef f():\n    return [None for Alias in Alias()]\n"),
        "f",
        &[plain("Alias")],
    );
}

/// Comprehension-element controls: first-iterable uses read the alias, attribute
/// and subscript targets bind nothing, the per-level leftmost
/// skip reapplies outward, and the default-position element use
/// reads the alias. Stay triple. Without the leftmost guard, second-iter and
/// nested-leftmost file bare; with the target_binds fallback, attr-target and
/// sub-target file bare; with the guard on the innermost comprehension only,
/// nested-leftmost alone files bare.
#[test]
fn fe_comp_controls() {
    let triple = [plain("Alias"), plain("Widget"), init("test.Widget")];
    let mut failed = Vec::new();
    for (label, tail, caller, want) in [
        (
            "first-iter",
            "Alias = Widget\ndef f():\n    return [Alias() for x in xs]\n",
            "f",
            triple.as_slice(),
        ),
        (
            "dict",
            "Alias = Widget\ndef f():\n    return {k: Alias() for x in xs}\n",
            "f",
            triple.as_slice(),
        ),
        (
            "lambda-iter",
            "Alias = Widget\ndef f():\n    return lambda: [x for x in Alias()]\n",
            "f",
            triple.as_slice(),
        ),
        (
            "second-iter",
            "Alias = Widget\ndef f():\n    return [x for x in Alias() for Alias in ys]\n",
            "f",
            triple.as_slice(),
        ),
        (
            "attr-target",
            "Alias = Widget\ndef f():\n    return [Alias() for obj.Alias in xs]\n",
            "f",
            triple.as_slice(),
        ),
        (
            "sub-target",
            "Alias = Widget\ndef f():\n    return [Alias() for obj[Alias] in xs]\n",
            "f",
            triple.as_slice(),
        ),
        (
            "default-comp-ctl",
            "Alias = Widget\ndef g(x=[Alias() for y in xs]):\n    pass\n",
            "g",
            triple.as_slice(),
        ),
        (
            "nested-leftmost",
            "Alias = Widget\ndef f():\n    return [x for x in [y for y in Alias()] for Alias in zs]\n",
            "f",
            triple.as_slice(),
        ),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != want {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Subscript-index over-veto: the ancestor walk counts a use
/// inside a subscript target, but CPython calls the alias there.
/// Deferred with own-iter (same parameter walk). Without the ancestor walk the true
/// triple files.
#[test]
fn fe_obj_subscript_overveto() {
    expect_calls(
        &alias_src("Alias = Widget\ndef f():\n    return [0 for obj[Alias()] in xs]\n"),
        "f",
        &[plain("Alias")],
    );
}

/// A `with ... as (x, y)` tuple rebinds its leaves: the call before
/// the statement keeps its tag, the one after files none, exactly like
/// the plain form.
#[test]
fn with_tuple_target_poisons_binding() {
    let functions = functions_of_py(&alias_src(
        "def f(x: Widget, cm):\n    x.m()\n    with cm as (x, y):\n        pass\n    x.n()\n",
    ));
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["test.Widget".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A `with ... as [x, y]` list rebinds its leaves the same way.
#[test]
fn with_list_target_poisons_binding() {
    let functions = functions_of_py(&alias_src(
        "def f(x: Widget, cm):\n    x.m()\n    with cm as [x, y]:\n        pass\n    x.n()\n",
    ));
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["test.Widget".to_string()]);
    assert!(tagged(calls, "n").is_empty());
}

/// A module-level `with ... as (x, y)` rebinds the module name: a later
/// function cannot trust the declared type.
#[test]
fn with_tuple_target_poisons_module_binding() {
    let functions = functions_of_py(&alias_src(
        "x: Widget = make()\nwith cm as (x, y):\n    pass\ndef f():\n    x.m()\n",
    ));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A module-level `with ... as [x, y]` rebinds the module name too.
#[test]
fn with_list_target_poisons_module_binding() {
    let functions = functions_of_py(&alias_src(
        "x: Widget = make()\nwith cm as [x, y]:\n    pass\ndef f():\n    x.m()\n",
    ));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
}

/// A `with ... as xs[x]` subscript stores through its head: the index
/// is a use, so the tag survives on both sides of the statement.
#[test]
fn with_subscript_target_keeps_tag() {
    let functions = functions_of_py(&alias_src(
        "def f(x: Widget, cm, xs):\n    x.m()\n    with cm as xs[x]:\n        pass\n    x.n()\n",
    ));
    let calls = calls_of(&functions, "f");
    assert_eq!(tagged(calls, "m"), vec!["test.Widget".to_string()]);
    assert_eq!(tagged(calls, "n"), vec!["test.Widget".to_string()]);
}

/// A plain `with ... as x` at module scope rebinds only `x`, and an
/// untouched module name keeps its tag.
#[test]
fn with_module_controls() {
    let functions = functions_of_py(&alias_src(
        "x: Widget = make()\nwith cm as x:\n    pass\ndef f():\n    x.m()\n",
    ));
    assert!(tagged(calls_of(&functions, "f"), "m").is_empty());
    let functions = functions_of_py(&alias_src("x: Widget = make()\ndef f():\n    x.m()\n"));
    assert_eq!(
        tagged(calls_of(&functions, "f"), "m"),
        vec!["test.Widget".to_string()]
    );
}

/// Global-skip correction: a `global` use jumps straight to the
/// module, so the enclosing function's rebinding never meets it.
#[test]
fn global_skip_jumps_to_module() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    Alias = Gadget\n    def f():\n        global Alias\n        return Alias()\n    return f()\n"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Global-skip middle declaration: a `global` in the middle function sends a
/// deeper use to the module past the enclosing rebinding.
#[test]
fn global_skip_middle_declaration() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    Alias = Gadget\n    def middle():\n        global Alias\n        def f():\n            return Alias()\n        return f()\n    return middle()\n"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Global-skip no-declaration control: without a `global` anywhere on the
/// path, the use sees the enclosing rebinding.
#[test]
fn global_skip_no_declaration_control() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    Alias = Gadget\n    def middle():\n        def f():\n            return Alias()\n        return f()\n    return middle()\n"),
        "f",
        &[plain("Alias"), plain("Gadget"), init("test.Gadget")],
    );
}

/// Global-skip nearer-rebinding control: a `global` in the outer function
/// does not skip a nearer rebinding; the use sees middle's `Gadget`.
/// With any declarer skipping every body, this files Widget.
#[test]
fn global_skip_nearer_rebinding() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    global Alias\n    def middle():\n        Alias = Gadget\n        def f():\n            return Alias()\n        return f()\n    return middle()\n"),
        "f",
        &[plain("Alias"), plain("Gadget"), init("test.Gadget")],
    );
}

/// Global-skip class-suite control: a `global` in a class suite never
/// counts, so the method sees the enclosing rebinding's `Gadget`.
/// With the search descending into classes, this files Widget.
#[test]
fn global_skip_class_suite_global() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    Alias = Gadget\n    class K:\n        global Alias\n        def g(self):\n            Alias()\n"),
        "g",
        &[plain("Alias"), plain("Gadget"), init("test.Gadget")],
    );
}

/// Global-skip class guard: a nearer class type parameter binds the use
/// before the module jump, so the generic-class method files bare.
/// With the guard vetoing nothing, this files the triple.
#[test]
fn global_skip_class_guard() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer(Alias):\n    def middle():\n        global Alias\n        class Box[Alias]:\n            def qm(self):\n                Alias()\n            y = 1\n        return Box\n    return middle\n"),
        "qm",
        &[plain("Alias")],
    );
}

/// Global-skip class-guard control: the method's own `global` wins over the
/// class binding, so the module triple files.
#[test]
fn global_skip_class_guard_control() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer(Alias):\n    def middle():\n        global Alias\n        class Box[Alias]:\n            def qm(self):\n                global Alias\n                Alias()\n            y = 1\n        return Box\n    return middle\n"),
        "qm",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Global-skip over-veto control: the class sits outside the declaring
/// function, so the lookup reaches the `global` first and the
/// module triple files. With the unbounded walk, this files bare here.
#[test]
fn global_skip_class_outside_declarer() {
    expect_calls(
        &alias_src("Alias = Widget\nclass Box[Alias]:\n    def dm(self):\n        global Alias\n        def f():\n            Alias()\n        return f()\n"),
        "f",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Global-skip over-veto control through a lambda: the `global` in the
/// enclosing function wins over the outer class binding.
/// With the unbounded walk, this files bare here.
#[test]
fn global_skip_lambda_under_declarer() {
    expect_calls(
        &alias_src("Alias = Widget\nclass Box[Alias]:\n    def ql(self):\n        global Alias\n        return (lambda: Alias())()\n"),
        "ql",
        &[plain("Alias"), plain("Widget"), init("test.Widget")],
    );
}

/// Global-skip nested-class pin: the walk looks past a plain inner class
/// to the outer generic's binding, so the method files bare.
/// Stopping at the first class files Widget.
#[test]
fn global_skip_nested_inner_class() {
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    global Alias\n    class Box[Alias]:\n        class Inner:\n            def qn(self):\n                Alias()\n            y = 1\n        return Inner\n    return Box\n"),
        "qn",
        &[plain("Alias")],
    );
}

/// Deep-nonlocal-owner flips: a `nonlocal` write more than one level down
/// counts at the function owning the name, so the outer proof
/// vetoes. Each row filed Widget under the committed code; runtimes give Gadget. The rdm
/// row pins the reading walk: its capture sits in a
/// nonlocal-declaring scope, so the owner comes from outward,
/// not the scope body (the reading-scope-identity variant files it Widget).
/// Without the router every row files Widget.
#[test]
fn deep_flips() {
    let mut failed = Vec::new();
    for (label, tail, caller, expected) in [
        ("p1", "def outer():\n    Alias = Widget\n    def middle():\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n        inner()\n    middle()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("middle")]),
        ("chain", "def outer():\n    Alias = Widget\n    def m1():\n        def m2():\n            nonlocal Alias\n            def m3():\n                nonlocal Alias\n                Alias = Gadget\n            m3()\n        m2()\n    m1()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("m1")]),
        ("gap", "def outer():\n    Alias = Widget\n    def m2():\n        nonlocal Alias\n        def x():\n            def m3():\n                nonlocal Alias\n                Alias = Gadget\n            m3()\n        x()\n    m2()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("m2")]),
        ("class-between", "def outer():\n    Alias = Widget\n    class K:\n        Alias = 5\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n    K.inner()\n    return Alias()\n", "outer", vec![plain("Alias"), recv("inner", "test.outer.<locals>.K")]),
        ("class-declarer", "def outer():\n    Alias = Widget\n    def middle():\n        class K:\n            nonlocal Alias\n            Alias = Gadget\n    middle()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("middle")]),
        ("class-global", "def outer():\n    Alias = Widget\n    class K:\n        global Alias\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n    K.inner()\n    return Alias()\n", "outer", vec![plain("Alias"), recv("inner", "test.outer.<locals>.K")]),
        ("nested-declarer", "def outer():\n    Alias = Widget\n    class K:\n        class J:\n            nonlocal Alias\n            Alias = Gadget\n    return Alias()\n", "outer", vec![plain("Alias")]),
        ("class-at-depth", "def outer():\n    Alias = Widget\n    def middle():\n        class K:\n            Alias = 5\n            def inner():\n                nonlocal Alias\n                Alias = Gadget\n        K.inner()\n    middle()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("middle")]),
        ("comp-r1", "def outer():\n    Alias = Widget\n    def middle():\n        [Alias for Alias in range(3)]\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("comp-r2", "def outer():\n    Alias = Widget\n    def middle():\n        [0 for Alias in range(3)]\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n        inner()\n    middle()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("middle")]),
        ("lambda-walrus", "def outer():\n    Alias = Widget\n    def middle():\n        f = lambda: (Alias := 5)\n        def m2():\n            def inner():\n                nonlocal Alias\n                Alias = Gadget\n            inner()\n        m2()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("header-h5s", "def outer():\n    Alias = Widget\n    def x():\n        def m2():\n            nonlocal Alias\n            def g(y=(Alias := Gadget)):\n                pass\n        m2()\n    def sib():\n        return Alias()\n    x()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("from-bare", "def outer():\n    Alias = Widget\n    def middle():\n        from Alias import x\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("import-as", "def outer():\n    Alias = Widget\n    def middle():\n        import Alias.b as Z\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("rdm", "class K:\n    def outer():\n        _K__A = Gadget\n        def middle():\n            nonlocal __A\n            _K__A = Widget\n            def inner():\n                def deep():\n                    nonlocal __A\n                    __A = Gadget\n                deep()\n            inner()\n            return _K__A()\n        return middle()\n", "middle", vec![plain("_K__A"), plain("inner")]),
        ("rdm-shadow", "def outer():\n    _K__A = Gadget\n    class K:\n        _K__A = 0\n        def middle():\n            nonlocal __A\n            _K__A = Widget\n            def inner():\n                def deep():\n                    nonlocal __A\n                    __A = Gadget\n                deep()\n            inner()\n            return _K__A()\n    return K.middle()\n", "middle", vec![plain("_K__A"), plain("inner")]),
        ("import-spaced", "def outer():\n    Alias = Widget\n    def middle():\n        def deep():\n            nonlocal Alias\n            import Alias .b\n        deep()\n    middle()\n    def sib(): return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("sib-order-before", "def outer():\n    _K__A = Widget\n    class K: pass\n    def mid():\n        def deep():\n            nonlocal _K__A\n            __A = Gadget\n        deep()\n    mid()\n    def sib(): return _K__A()\n    return sib()\n", "sib", vec![plain("Widget"), plain("_K__A"), init("test.Widget")]),
        ("lamhdr-deep", "def outer():\n    Alias = Widget\n    def m1():\n        def m2():\n            nonlocal Alias\n            f = lambda y=(Alias := Gadget): y\n        m2()\n    m1()\n    def sib(): return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("lamhdr-suite", "def outer():\n    Alias = Widget\n    def m1():\n        class Q:\n            nonlocal Alias\n            f = lambda y=(Alias := Gadget): y\n    m1()\n    def sib(): return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("lamhdr-nested", "def outer():\n    Alias = Widget\n    def m1():\n        def m2():\n            nonlocal Alias\n            f = lambda y=(lambda z=(Alias := Gadget): z): y\n        m2()\n    m1()\n    def sib(): return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("deep-default", "def outer():\n    Alias = Widget\n    def middle():\n        def deep():\n            nonlocal Alias\n            f = lambda y=(Alias := Gadget): y\n        deep()\n    middle()\n    def sib(): return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("sib-order-after", "def outer():\n    _K__A = Widget\n    def mid():\n        def deep():\n            nonlocal _K__A\n            __A = Gadget\n        deep()\n    class K: pass\n    mid()\n    def sib(): return _K__A()\n    return sib()\n", "sib", vec![plain("Widget"), plain("_K__A"), init("test.Widget")]),
        ("attr-store", "def outer():\n    Alias = Widget\n    def middle():\n        Alias.x = 1\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n", "sib", vec![plain("Alias")]),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != expected.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Deep-nonlocal-owner middle uses: the imported-base twin files bare (soundness fix, runtime Widget);
/// The value-ignoring counter files bare as signed accepted cost (runtime Gadget, but the
/// counter ignores values; a direct double write vetoes the
/// same way). The third row repeats the value-ignoring counter through a nested reader.
/// All three filed Gadget under the committed code. Keeping only the outermost binder
/// false-proofs the first row Gadget, so the nearest owner is pinned.
#[test]
fn middle_uses() {
    for (tail, caller) in [
        ("def outer():\n    Alias = Widget\n    def middle():\n        Alias = Gadget\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Widget\n            deep()\n        inner()\n        return Alias()\n    return middle()\n", "middle"),
        ("def outer():\n    Alias = Widget\n    def middle():\n        Alias = Gadget\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n        return Alias()\n    return middle()\n", "middle"),
        ("def outer():\n    Alias = Widget\n    def middle():\n        Alias = Gadget\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        def g():\n            return Alias()\n        inner()\n        return g()\n    return middle()\n", "g"),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        assert!(!got.contains(&plain("Widget")) && !got.contains(&plain("Gadget")), "{tail:?}: {got:?}");
    }
}

/// Deep-nonlocal-owner binder look-alike flips: each middle form looks like a
/// binding but binds nothing, so the deep write routes outward.
/// All filed Widget under the committed code; runtimes give Gadget (starred shapes are
/// dead at runtime and pin fail-closed bare). Without the genexp binder arm or
/// descending into nested binder arms, flip rows file Widget.
#[test]
fn twin_flips() {
    let deep = |bind: &str| {
        let indented: Vec<String> = bind.lines().map(|l| format!("        {l}")).collect();
        format!(
            "def outer():\n    Alias = Widget\n    def middle():\n{}\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n",
            indented.join("\n")
        )
    };
    let mut failed = Vec::new();
    for (label, tail) in [
        ("type-param", deep("type T[Alias] = int")),
        ("tuple-attr", deep("(Alias.x, b) = (1, 2)")),
        ("subscr-index", deep("q = {}\nq[Alias] = 1")),
        ("subscr-store", deep("Alias[0] = 1")),
        (
            "match-class",
            deep("match 1:\n    case Alias():\n        pass"),
        ),
        (
            "match-value",
            deep("match 1:\n    case Alias.B:\n        pass"),
        ),
        (
            "match-kw",
            deep("match 1:\n    case K(Alias=1):\n        pass"),
        ),
        ("import-xA", deep("import os.Alias")),
        ("del-attr", deep("del Alias.x")),
        ("for-attr", deep("for Alias.x in []:\n    pass")),
        ("with-read", deep("with Alias:\n    pass")),
        (
            "except-read",
            deep("try:\n    pass\nexcept Alias:\n    pass"),
        ),
        ("lambda-param", deep("f = lambda Alias: Alias")),
        ("genexp-target", deep("list(Alias for Alias in range(3))")),
        ("class-body-assign", deep("class K:\n    Alias = 5")),
        ("aug-attr", deep("Alias.x += 1")),
        ("nested-def-param", deep("def g(Alias):\n    pass")),
        ("def-type-param", deep("def g[Alias]:\n    pass")),
        ("class-type-param", deep("class K[Alias]:\n    pass")),
        (
            "defname-in-class",
            deep("class K:\n    def Alias():\n        pass"),
        ),
        (
            "defname-in-def",
            deep("def x():\n    def Alias():\n        pass"),
        ),
    ] {
        let functions = functions_of_py(&alias_src(&tail));
        let got = calls_of(&functions, "sib");
        if got != [plain("Alias")].as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Deep-nonlocal-owner def-name rows: a same-name def in the middle must not own
/// (raw-name matching would false-proof the class case), and a
/// declarer named Alias with the write nested in a class stays
/// Vetoed by the committed code through the nested-name count: the row locks that
/// behavior instead.
#[test]
fn defname_twins() {
    expect_calls(
        &alias_src("def outer():\n    Alias = Widget\n    class K:\n        def Alias():\n            nonlocal Alias\n            Alias = Gadget\n    return Alias()\n"),
        "outer",
        &[plain("Alias")],
    );
    expect_calls(
        &alias_src("def outer():\n    Alias = Widget\n    def Alias():\n        class J:\n            nonlocal Alias\n            Alias = Gadget\n    return Alias()\n"),
        "outer",
        &[plain("Alias")],
    );
}

/// Deep-nonlocal-owner mangling rows: the owner walk mangles each side in its
/// own class context and vetoes on mismatch. The `class _`
/// shape, its reverse twin, the routed-spelling pin, the `___A`
/// pin, the `K__L` pins below and above, the class-above pins,
/// and the one-level twin pair file bare (runtimes Gadget, and the committed code
/// keeps Widget on both twins); the `class K` twin keeps Widget through
/// mangled matching (def-only matching files it bare). The Kelvin pair
/// files bare on shared-spelling matching (runtimes Gadget); only the
/// NFKC pair needs cross-spelling normalization (without it exactly those
/// two file Widget).
/// Def-only matching, dropped triple exclusion, dropped normalization, raw
/// effective identity, and owner-class matching file their rows Widget.
#[test]
fn mangling() {
    let mut failed = Vec::new();
    for (label, tail, caller, expected) in [
        ("mangle-under", "def outer():\n    __A = Widget\n    class K:\n        def middle():\n            def __A(): pass\n            class _:\n                nonlocal __A\n                __A = Gadget\n        middle()\n    def sib(): return __A()\n    return sib()\n",
         "sib", vec![plain("__A")]),
        ("revtwin", "def outer():\n    _K__A = Widget\n    class K:\n        def inner():\n            nonlocal __A\n            _K__A = Gadget\n        inner()\n    def sib(): return _K__A()\n    return sib()\n",
         "sib", vec![plain("_K__A")]),
        ("v11route", "def outer():\n    _K__A = Widget\n    class K:\n        def inner():\n            nonlocal _K__A\n            __A = Gadget\n        inner()\n    def sib(): return _K__A()\n    return sib()\n",
         "sib", vec![plain("_K__A")]),
        ("classK-twin-keep", "def outer():\n    __A = Widget\n    class K:\n        def middle():\n            def __A(): pass\n            class K:\n                nonlocal __A\n                __A = Gadget\n        middle()\n    def sib(): return __A()\n    return sib()\n",
         "sib", vec![plain("Widget"), plain("__A"), init("test.Widget")]),
        ("t3", "def outer():\n    ___A = Widget\n    class K:\n        def middle():\n            def ___A(): pass\n            class _:\n                nonlocal ___A\n                ___A = Gadget\n        middle()\n    def sib(): return ___A()\n    return sib()\n",
         "sib", vec![plain("___A")]),
        ("k__l-below", "def outer():\n    _K__L__A = Widget\n    class K__L:\n        def inner():\n            nonlocal _K__L__A\n            __A = Gadget\n        inner()\n    def sib(): return _K__L__A()\n    return sib()\n",
         "sib", vec![plain("_K__L__A")]),
        ("lvl1-mangle", "def outer():\n    _K__A = Widget\n    class K:\n        def inner():\n            nonlocal __A\n            __A = Gadget\n        inner()\n    return _K__A()\n",
         "outer", vec![plain("_K__A"), plain("inner")]),
        ("k-above", "class K:\n    def outer():\n        __A = Widget\n        def middle():\n            def deep():\n                nonlocal __A\n                __A = Gadget\n            deep()\n        middle()\n        def sib():\n            return __A()\n        return sib()\n",
         "sib", vec![plain("__A")]),
        ("kl-above", "class K__L:\n    def outer():\n        _K__L__A = Widget\n        def middle():\n            def deep():\n                nonlocal __A\n                __A = Gadget\n            deep()\n        middle()\n        def sib():\n            return _K__L__A()\n        return sib()\n",
         "sib", vec![plain("_K__L__A")]),
        ("twin1", "class K:\n    def outer():\n        _K__A = Widget\n        def inner():\n            nonlocal _K__A\n            __A = Gadget\n        inner()\n        return _K__A()\n",
         "outer", vec![plain("_K__A"), plain("inner")]),
        ("twinrev", "class K:\n    def outer():\n        __A = Widget\n        def inner():\n            nonlocal __A\n            _K__A = Gadget\n        inner()\n        return __A()\n",
         "outer", vec![plain("__A"), plain("inner")]),
        ("kelvin", "def outer():\n    _K__A = Widget\n    class K:\n        def inner():\n            nonlocal _K__A\n            __A = Gadget\n        inner()\n    def sib(): return _K__A()\n    return sib()\n",
         "sib", vec![plain("_K__A")]),
        ("raw-cross", "def outer():\n    __A = Widget\n    _K__A = 0\n    class K:\n        def m():\n            def d():\n                nonlocal __A\n                __A = Gadget\n            d()\n    def sib(): return __A()\n    return sib()\n",
         "sib", vec![plain("Widget"), plain("__A"), init("test.Widget")]),
        ("spell-nondunder", "class K:\n    def outer():\n        _Kfoo = Widget\n        def m():\n            def d():\n                nonlocal _Kfoo\n                foo = 1\n            d()\n        m()\n        def sib(): return _Kfoo()\n        return sib()\n",
         "sib", vec![plain("Widget"), plain("_Kfoo"), init("test.Widget")]),
        ("nfkc-write", "def outer():\n    K = Widget\n    def middle():\n        def deep():\n            nonlocal K\n            K = Gadget\n        deep()\n    middle()\n    def sib(): return K()\n    return sib()\n",
         "sib", vec![plain("K")]),
        ("nfkc-decl-write", "def outer():\n    K = Widget\n    def middle():\n        def deep():\n            nonlocal K\n            K = Gadget\n        deep()\n    middle()\n    def sib(): return K()\n    return sib()\n",
         "sib", vec![plain("K")]),
        ("kelvin-above", "class K:\n    def outer():\n        _K__A = Widget\n        def middle():\n            def deep():\n                nonlocal __A\n                __A = Gadget\n            deep()\n        middle()\n        def sib():\n            return _K__A()\n        return sib()\n",
         "sib", vec![plain("_K__A")]),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != expected.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Deep-nonlocal-owner binder keeps: each middle form truly binds, so the deep
/// write stays local and the outer proof stands. A declaration-only relay files
/// the planned-narrowing rows bare.
#[test]
fn binder_keeps() {
    let triple = vec![plain("Alias"), plain("Widget"), init("test.Widget")];
    let deep = |bind: &str| {
        let indented: Vec<String> = bind.lines().map(|l| format!("        {l}")).collect();
        format!(
            "def outer():\n    Alias = Widget\n    def middle():\n{}\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n",
            indented.join("\n")
        )
    };
    let mut failed = Vec::new();
    for (label, tail) in [
        ("near", deep("Alias = Gadget")),
        ("for", deep("for Alias in range(3):\n    pass")),
        ("near-import", deep("import collections as Alias")),
        ("from-as", deep("from os import path as Alias")),
        ("del", deep("def inner2():\n    def deep2():\n        nonlocal Alias\n        Alias = Gadget\n    deep2()\ninner2()\ndel Alias")),
        ("comp-walrus", deep("[(Alias := 5) for _ in range(1)]")),
        ("lambda-default-walrus", deep("f = lambda y=(Alias := 5): y")),
        ("default-walrus", deep("def g(x=(Alias := int)):\n    pass")),
        ("type-alias", deep("type Alias = int")),
        ("ann-only", deep("Alias: int")),
        ("augassign", deep("Alias += 1")),
        ("match-capture", deep("match 1:\n    case [Alias]:\n        pass")),
        ("with-as", deep("with q as Alias:\n    pass")),
        ("except-as", deep("try:\n    pass\nexcept E as Alias:\n    pass")),
        ("destructure", deep("Alias, b = 1, 2")),
        ("import-dotted", deep("import Alias.b")),
        ("from-name", deep("from os import Alias")),
        ("nested-def", deep("def Alias():\n    pass")),
        ("class-kw-walrus", deep("class K(metaclass=(Alias := type)):\n    pass")),
        ("params", "def outer():\n    Alias = Widget\n    def middle(Alias=Widget):\n        def inner():\n            def deep():\n                nonlocal Alias\n                Alias = Gadget\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n".to_string()),
        ("x-owns", "def outer():\n    Alias = Widget\n    def x():\n        def m3(y=(Alias := 5)):\n            nonlocal Alias\n            Alias = Gadget\n        m3()\n    def sib():\n        return Alias()\n    x()\n    return sib()\n".to_string()),
        ("suite-no-nonlocal", "def outer():\n    Alias = Widget\n    def middle():\n        def inner():\n            def deep():\n                nonlocal Alias\n                class K:\n                    Alias = 5\n            deep()\n        inner()\n    def sib():\n        return Alias()\n    middle()\n    return sib()\n".to_string()),
        ("declonly-class-suite", "def outer():\n    Alias = Widget\n    class K:\n        nonlocal Alias\n    def sib():\n        return Alias()\n    return sib()\n".to_string()),
        ("f5s", "def outer():\n    Alias = Widget\n    def m2():\n        nonlocal Alias\n        print(Alias)\n    def sib():\n        return Alias()\n    m2()\n    return sib()\n".to_string()),
    ] {
        let functions = functions_of_py(&alias_src(&tail));
        let got = calls_of(&functions, "sib");
        if got != triple.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
    expect_calls(
        &alias_src("Alias = Widget\ndef outer():\n    Alias = Gadget\n    def middle():\n        def inner():\n            nonlocal Alias\n            Alias = Gadget\n        inner()\n    middle()\ndef g():\n    return Alias()\n"),
        "g",
        &triple,
    );
    expect_calls(
        &alias_src("def outer():\n    _K__A = Widget\n    class K:\n        def middle():\n            class J(metaclass=(__A := type)):\n                pass\n            def inner():\n                def deep():\n                    nonlocal __A\n                    __A = Gadget\n                deep()\n            inner()\n        middle()\n    def sib(): return _K__A()\n    return sib()\n"),
        "sib",
        &[plain("Widget"), plain("_K__A"), init("test.Widget")],
    );
}

/// Deep-nonlocal-owner header keeps: one-level declarer headers route nowhere
/// new, so H1s/H2s/H6s and the exact lambda-header shape stay
/// bare, and plain one-level relays keep their verdicts. The
/// opaque-forcing variant files only the comphead row Widget: a
/// comprehension target in a declarer header counts through
/// the fallthrough the variant removes, and the router rightly
/// recounts nothing there (targets never write nonlocal
/// cells). The row's bare mirrors the committed code; the runtime keeps Widget,
/// a pre-existing over-count outside this change. The
/// lambda-header row stays bare through flow facts and locks
/// that no-change. The spaced-import row files bare like its
/// unspaced twin: dotted heads read the first identifier, never
/// a text split (without import-text splitting it files Widget).
#[test]
fn header_rows() {
    let mut failed = Vec::new();
    for (label, tail, caller, expected) in [
        ("h1s", "def outer():\n    Alias = Widget\n    def m2():\n        nonlocal Alias\n        def g(x=(Alias := Gadget)):\n            pass\n    def sib():\n        return Alias()\n    m2()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("h2s", "def outer():\n    Alias = Widget\n    def m2():\n        nonlocal Alias\n        def Alias():\n            pass\n    def sib():\n        return Alias()\n    m2()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("h6s", "def outer():\n    Alias = Widget\n    def m2():\n        nonlocal Alias\n        f = lambda y=(Alias := Gadget): y\n    def sib():\n        return Alias()\n    m2()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("lambda-header", "def outer():\n    Alias = Widget\n    def inner(y=lambda: (Alias := Gadget)):\n        nonlocal Alias\n        print(Alias)\n    inner()\n    return Alias()\n", "outer", vec![plain("Alias"), plain("inner")]),
        ("import-direct-spaced", "def outer():\n    Alias = Widget\n    def deep():\n        nonlocal Alias\n        import Alias .b\n    deep()\n    def sib():\n        return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
        ("comphead", "def outer():\n    Alias = Widget\n    y = [1]\n    def m2(x=[Alias for Alias in y]):\n        nonlocal Alias\n        return x\n    m2()\n    def sib():\n        return Alias()\n    return sib()\n", "sib", vec![plain("Alias")]),
    ] {
        let functions = functions_of_py(&alias_src(tail));
        let got = calls_of(&functions, caller);
        if got != expected.as_slice() {
            failed.push((label, format!("{got:?}")));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
    expect_calls(
        &alias_src("def outer():\n    Alias = Widget\n    def inner():\n        nonlocal Alias\n        Alias = Gadget\n    inner()\n    return Alias()\n"),
        "outer",
        &[plain("Alias"), plain("inner")],
    );
    expect_calls(
        &alias_src("def outer():\n    Alias = Widget\n    def inner():\n        nonlocal Alias\n        list(0 for Alias in [Gadget])\n    inner()\n    return Alias()\n"),
        "outer",
        &[plain("Alias"), plain("inner")],
    );
    expect_calls(
        &alias_src("def outer():\n    Alias = Widget\n    Alias = Widget\n    return Alias()\n"),
        "outer",
        &[plain("Alias")],
    );
}

/// Deep-nonlocal-owner over-count witnesses: deep declarer bodies holding a
/// comprehension target or lambda-body walrus file bare although
/// runtimes give Widget. The full Alias routed count keeps them
/// (fail closed); the family is the documented precision loss.
/// Dropping any count arm files its row Widget.
#[test]
fn overcount_witnesses() {
    for tail in [
        "def outer():\n    Alias = Widget\n    def middle():\n        def m3():\n            nonlocal Alias\n            [0 for Alias in range(1)]\n        m3()\n    middle()\n    return Alias()\n",
        "def outer():\n    Alias = Widget\n    def middle():\n        def m3():\n            nonlocal Alias\n            list(0 for Alias in [Gadget])\n        m3()\n    middle()\n    return Alias()\n",
        "def outer():\n    Alias = Widget\n    def middle():\n        def m3():\n            nonlocal Alias\n            f = lambda: (Alias := Gadget)\n        m3()\n    middle()\n    return Alias()\n",
    ] {
        expect_calls(&alias_src(tail), "outer", &[plain("Alias"), plain("middle")]);
    }
}
