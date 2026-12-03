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

/// A class-body annotation proves the attribute the same way: no
/// constructor write needed.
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
    assert_eq!(
        tagged(calls_of(&functions, "touch"), "m"),
        vec!["Helper".to_string()]
    );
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
