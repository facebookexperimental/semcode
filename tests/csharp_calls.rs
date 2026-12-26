// SPDX-License-Identifier: MIT OR Apache-2.0
//
// C# through the index: who calls a method, what a method calls, and what
// both answers say about the calls they could not decide on.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        // Do not inherit developer's git configuration.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

/// Two classes with a `Load`, each calling its own `Refresh`; a window in
/// two parts, whose clock is declared in the part that does not use it.
const FIXTURE: [(&str, &str); 10] = [
    (
        "src/Orders.cs",
        "namespace Shop.Orders;\n\
         public class OrderList\n\
         {\n\
             public void Load() { Refresh(); }\n\
             public void Refresh() { }\n\
             public void Refresh(int page) { }\n\
         }\n\
         public class Order\n\
         {\n\
             public Customer Buyer { get; set; }\n\
             public Order(int id) { }\n\
             public void Submit() { }\n\
         }\n\
         public class Customer { public void Notify(string text) { } }\n",
    ),
    (
        "src/Users.cs",
        "namespace Shop.Users;\n\
         public class UserList\n\
         {\n\
             public void Load() { Refresh(); }\n\
             public void Refresh() { }\n\
         }\n",
    ),
    (
        "src/Window.cs",
        "using Shop.Orders;\n\
         namespace Shop\n\
         {\n\
             public partial class Window\n\
             {\n\
                 private readonly OrderList _list;\n\
                 private Timer clock;\n\
             }\n\
             public class Timer { public event Action Done; public void Tick() { } }\n\
             public static class Log { public static void Write(string text) { } }\n\
         }\n",
    ),
    (
        "tools/WindowEvents.cs",
        "using Shop.Orders;\n\
         namespace Shop\n\
         {\n\
             partial class Window\n\
             {\n\
                 void OnOpen()\n\
                 {\n\
                     _list.Refresh(2);\n\
                     clock.Tick();\n\
                     Log.Write(\"open\");\n\
                     var order = new Order(1);\n\
                     order.Submit();\n\
                     order.Buyer.Notify(\"ready\");\n\
                     var other = Repository.Find(2);\n\
                     other.Submit();\n\
                     Library.Make().Notify(\"now\");\n\
                 }\n\
             }\n\
         }\n",
    ),
    (
        "editor/Prefs.cs",
        "namespace Editor;\n\
         public class Prefs { public void Show() { } }\n\
         public class Host { public static Shop.Timer Clock { get; } }\n\
         class Menu { void Click() { new Prefs().Show(); Editor.Host.Clock.Tick(); } }\n",
    ),
    (
        "viewer/Prefs.cs",
        "namespace Viewer;\n\
         public class Prefs { public void Show() { } }\n\
         class Menu { void Click() { new Prefs().Show(); } }\n",
    ),
    (
        "src/Repository.cs",
        "using System.Threading.Tasks;\n\
         namespace Shop.Data;\n\
         public static class Repository\n\
         {\n\
             public static Order Find(int id) { return null; }\n\
             public static Task<IList<Order>> All(int limit = 10) => null;\n\
         }\n\
         public static class Texts\n\
         {\n\
             public static string Shout(this string text) => text;\n\
             public static int Total<T>(this IEnumerable<T> items) => 0;\n\
         }\n",
    ),
    (
        "src/Report.cs",
        "using Shop.Orders;\n\
         namespace Shop;\n\
         public class Report\n\
         {\n\
             private Order _last;\n\
             public Report(Timer timer) { timer.Done += OnDone; }\n\
             void OnDone() { }\n\
             public string Title { get { return Build(); } }\n\
             string Build() => \"\";\n\
             async Task Run(string name)\n\
             {\n\
                 foreach (var order in await Repository.All()) order.Submit();\n\
                 name.Shout();\n\
                 new List<int>().Total();\n\
             }\n\
         }\n",
    ),
    (
        "src/Stores.cs",
        "namespace Shop.Stores;\n\
         public interface IStore { void Save(int item); }\n\
         public abstract class Base\n\
         {\n\
             public virtual void Load() { }\n\
             public Shop.Timer Clock;\n\
             protected void Log() { }\n\
         }\n\
         public class FileStore : Base, IStore\n\
         {\n\
             public override void Load() { base.Load(); Log(); }\n\
             public void Save(int item) { Clock.Tick(); }\n\
         }\n\
         public class Copier\n\
         {\n\
             void Copy(IStore to, Base from) { from.Load(); to.Save(1); }\n\
             void Reload(FileStore store) { store.Load(); }\n\
         }\n",
    ),
    (
        "src/Printing.cs",
        "namespace Shop.Printing;\n\
         public interface IQueue\n\
         {\n\
             void Send(int page);\n\
             void Send(int page, bool urgent);\n\
         }\n\
         public abstract class Printer\n\
         {\n\
             public abstract void Print(string text);\n\
             public void Print(string text, int copies) { }\n\
             public static string Trim(string text, bool all = false) => Trim(text, all, true);\n\
             public static string Trim(string text, bool all, bool lower) { return text; }\n\
             partial void Done(int page);\n\
             partial void Done(int page) { }\n\
         }\n\
         public class Desk\n\
         {\n\
             void Work(IQueue queue, Printer printer)\n\
             {\n\
                 queue.Send(1);\n\
                 queue.Send(2, true);\n\
                 printer.Print(\"a\");\n\
                 printer.Print(\"a\", 2);\n\
                 Printer.Trim(\"a\");\n\
                 Printer.Trim(\"a\", true, true);\n\
             }\n\
         }\n",
    ),
];

async fn index_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    for (path, text) in FIXTURE {
        let path = repo.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "C# fixture"]);

    let git_sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cs".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

/// The callers of a method, each as `caller at file:line`.
async fn callers(db: &DatabaseManager, name: &str, sha: &str) -> Vec<String> {
    let mut found: Vec<String> = db
        .find_indirect_callers(name, sha)
        .await
        .unwrap()
        .iter()
        .map(|c| format!("{} at {}:{}", c.caller_name, c.site_file, c.site_line))
        .collect();
    found.sort();
    found
}

/// The text without its colors.
fn plain(text: &str) -> String {
    let mut parts = text.split("\x1b[");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str(part.split_once('m').map_or("", |(_, rest)| rest));
    }
    out
}

async fn callers_text(db: &DatabaseManager, name: &str, sha: &str) -> String {
    let mut out = Vec::new();
    semcode::callchain::show_callers_to_writer(db, name, &mut out, false, sha)
        .await
        .unwrap();
    plain(&String::from_utf8(out).unwrap())
}

async fn calls_text(db: &DatabaseManager, name: &str, sha: &str) -> String {
    let mut out = Vec::new();
    semcode::callchain::show_callees_to_writer(db, name, &mut out, false, sha)
        .await
        .unwrap();
    plain(&String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn callers_of_a_method_are_those_of_its_own_type() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "UserList::Refresh", &sha).await,
        ["Load at src/Users.cs:4"]
    );
    // The page overload is another method; its caller sits under tools/,
    // which in a kernel tree is another program and here is not.
    assert_eq!(
        callers(&db, "OrderList::Refresh", &sha).await,
        ["Load at src/Orders.cs:4"]
    );
    assert_eq!(
        callers(&db, "Order::Order", &sha).await,
        ["OnOpen at tools/WindowEvents.cs:11"]
    );
}

#[tokio::test]
async fn a_receiver_declared_elsewhere_is_typed_from_the_index() {
    let (_dir, db, sha) = index_fixture().await;

    // A field in the other part of the class, a property of a type that is
    // named with its namespace, and a field of a base class.
    assert_eq!(
        callers(&db, "Timer::Tick", &sha).await,
        [
            "Click at editor/Prefs.cs:4",
            "OnOpen at tools/WindowEvents.cs:9",
            "Save at src/Stores.cs:12"
        ]
    );
    for (method, line) in [
        // No member of the class is named Log, and a type is.
        ("Log::Write", 10),
        // A property of a type declared in another file.
        ("Customer::Notify", 13),
    ] {
        assert_eq!(
            callers(&db, method, &sha).await,
            [format!("OnOpen at tools/WindowEvents.cs:{line}")],
            "{method}"
        );
    }
}

#[tokio::test]
async fn a_call_on_a_receiver_of_unstated_type_is_reported_as_undecided() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "Order::Submit", &sha).await,
        [
            "OnOpen at tools/WindowEvents.cs:12",
            // Typed by what `Repository.Find` returns, in another file.
            "OnOpen at tools/WindowEvents.cs:15",
            // By what enumerating the awaited `Repository.All()` yields.
            "Run at src/Report.cs:12",
        ]
    );
    let text = callers_text(&db, "Customer::Notify", &sha).await;
    assert!(
        text.contains("Not decided: 1 C# call of a member named 'Notify'"),
        "{text}"
    );
    assert!(
        text.contains("OnOpen at tools/WindowEvents.cs:16 (Library.Make().Notify)"),
        "{text}"
    );

    let text = callers_text(&db, "Timer::Tick", &sha).await;
    assert!(!text.contains("Not decided"), "{text}");
}

#[tokio::test]
async fn calls_of_a_method_name_what_they_reach_and_what_they_do_not() {
    let (_dir, db, sha) = index_fixture().await;

    let text = calls_text(&db, "Window::OnOpen", &sha).await;
    for reached in [
        "Shop::Orders::OrderList::Refresh",
        "Shop::Timer::Tick",
        "Shop::Log::Write",
        "Shop::Orders::Order::Order",
        "Shop::Orders::Order::Submit",
        "Shop::Orders::Customer::Notify",
    ] {
        assert!(text.contains(reached), "{reached}: {text}");
    }
    assert!(text.contains("Not resolved: 2 C# calls"), "{text}");
    assert!(text.contains("Library.Make"), "{text}");
    assert!(text.contains("Library.Make().Notify"), "{text}");
    assert!(text.contains("Shop::Data::Repository::Find"), "{text}");

    // Asked by owner, one `Load` answers and not the other.
    let text = calls_text(&db, "UserList::Load", &sha).await;
    assert!(text.contains("Shop::Users::UserList::Refresh"), "{text}");
    assert!(!text.contains("OrderList"), "{text}");
}

#[tokio::test]
async fn a_type_of_the_same_name_in_another_namespace_is_another_type() {
    let (_dir, db, sha) = index_fixture().await;

    for (method, site) in [
        ("Editor::Prefs::Show", "editor/Prefs.cs:4"),
        ("Viewer::Prefs::Show", "viewer/Prefs.cs:3"),
    ] {
        assert_eq!(
            callers(&db, method, &sha).await,
            [format!("Click at {site}")],
            "{method}"
        );
    }
}

#[tokio::test]
async fn an_answer_about_data_does_not_read_as_an_absence() {
    let (_dir, db, sha) = index_fixture().await;

    let mut out = Vec::new();
    semcode::callchain::show_data_accesses_to_writer(&db, "Clock", None, &mut out, &sha)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("C# (.cs) files are in this tree"), "{text}");
}

#[tokio::test]
async fn a_handler_is_handed_over_and_not_called() {
    let (_dir, db, sha) = index_fixture().await;

    let text = callers_text(&db, "Report::OnDone", &sha).await;
    assert!(text.contains("1 place hands it over as a value"), "{text}");
    assert!(text.contains("Report at src/Report.cs:6"), "{text}");
    assert!(!text.contains("call it directly"), "{text}");
}

#[tokio::test]
async fn an_extension_method_is_called_on_what_it_extends() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "Texts::Shout", &sha).await,
        ["Run at src/Report.cs:13"]
    );
    // Whether a List<int> is an IEnumerable<T> is not in the source.
    assert!(callers(&db, "Texts::Total", &sha).await.is_empty());
    let text = callers_text(&db, "Texts::Total", &sha).await;
    assert!(text.contains("Run at src/Report.cs:14"), "{text}");
    assert!(text.contains("on List"), "{text}");
}

#[tokio::test]
async fn a_property_is_a_caller_and_its_own_uses_are_said_to_be_missing() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "Report::Build", &sha).await,
        ["Title at src/Report.cs:8"]
    );
    let text = callers_text(&db, "Report::Title", &sha).await;
    assert!(
        text.contains("'Title' is a field, property or event of Shop::Report"),
        "{text}"
    );
}

#[tokio::test]
async fn a_dotted_name_is_read_as_an_owner_path() {
    let (_dir, db, sha) = index_fixture().await;

    let text = callers_text(&db, "Shop.Timer.Tick", &sha).await;
    assert!(text.contains("tools/WindowEvents.cs:9"), "{text}");
    let text = calls_text(&db, "UserList.Load", &sha).await;
    assert!(text.contains("Shop::Users::UserList::Refresh"), "{text}");
}

#[tokio::test]
async fn a_call_through_an_interface_or_a_base_is_a_caller() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "FileStore::Save", &sha).await,
        ["Copy at src/Stores.cs:16"]
    );
    assert_eq!(
        callers(&db, "IStore::Save", &sha).await,
        ["Copy at src/Stores.cs:16"]
    );
    assert_eq!(
        callers(&db, "FileStore::Load", &sha).await,
        ["Copy at src/Stores.cs:16", "Reload at src/Stores.cs:17"]
    );
    // `base.Load()` runs the base's own; `store.Load()` never does.
    assert_eq!(
        callers(&db, "Base::Load", &sha).await,
        ["Copy at src/Stores.cs:16", "Load at src/Stores.cs:11"]
    );
    let text = callers_text(&db, "FileStore::Save", &sha).await;
    assert!(text.contains("IStore"), "{text}");
    let text = calls_text(&db, "Copier::Copy", &sha).await;
    assert!(text.contains("Shop::Stores::FileStore::Save"), "{text}");
    assert!(text.contains("Shop::Stores::Base::Load"), "{text}");
}

#[tokio::test]
async fn an_inherited_member_is_found_through_the_bases() {
    let (_dir, db, sha) = index_fixture().await;

    assert_eq!(
        callers(&db, "Base::Log", &sha).await,
        ["Load at src/Stores.cs:11"]
    );
    // `Clock` is a field of the base.
    assert!(callers(&db, "Timer::Tick", &sha)
        .await
        .contains(&"Save at src/Stores.cs:12".to_string()));
}

#[tokio::test]
async fn every_overload_has_its_own_callers() {
    let (_dir, db, sha) = index_fixture().await;

    // Of a method, of an interface, and of one without a body beside one
    // that has it.
    for (name, line, other, site, other_site) in [
        ("Printer::Trim", 11, 12, 24, 25),
        ("IQueue::Send", 4, 5, 20, 21),
        ("Printer::Print", 10, 9, 23, 22),
    ] {
        let at = |line| format!("Work at src/Printing.cs:{line}");
        for (line, other, site, other_site) in [
            (line, other, site, other_site),
            (other, line, other_site, site),
        ] {
            let asked = format!("{name}@src/Printing.cs:{line}");
            let text = callers_text(&db, &asked, &sha).await;
            assert!(text.contains(&at(site)), "{text}");
            assert!(!text.contains(&at(other_site)), "{text}");
            let hint = format!("{name}@src/Printing.cs:{other}' for (");
            assert!(text.contains(&hint), "{text}");
        }
        let text = callers_text(&db, name, &sha).await;
        assert!(text.contains(&at(site)), "{text}");
        assert!(!text.contains(&at(other_site)), "{text}");
        assert!(
            text.contains(&format!("{name}@src/Printing.cs:{other}' for (")),
            "{text}"
        );
    }
    // The one that forwards to the other is its caller.
    let text = callers_text(&db, "Printer::Trim@Printing.cs:12", &sha).await;
    assert!(text.contains("Trim at src/Printing.cs:11"), "{text}");
    // Two halves of one method are no overloads.
    let text = callers_text(&db, "Printer::Done", &sha).await;
    assert!(!text.contains("Not in this answer"), "{text}");
}

#[tokio::test]
async fn calls_are_those_of_the_overload_asked_for() {
    let (_dir, db, sha) = index_fixture().await;

    let text = calls_text(&db, "Printer.Trim@src/Printing.cs:11", &sha).await;
    assert!(text.contains("Shop::Printing::Printer::Trim"), "{text}");
    let text = calls_text(&db, "Printer.Trim@src/Printing.cs:12", &sha).await;
    assert!(text.contains("doesn't call any other functions"), "{text}");
}
