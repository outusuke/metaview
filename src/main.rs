mod analyze;
mod install;
mod model;

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use model::{Report, Value};
use std::{cell::{Cell, RefCell}, io::Write, path::{Path, PathBuf}, rc::Rc};

pub const APP_ID: &str = "io.github.example.MetaView";

struct Ui {
    win: adw::ApplicationWindow,
    stack: gtk::Stack,
    scroller: gtk::ScrolledWindow,
    toasts: adw::ToastOverlay,
    title: adw::WindowTitle,
    copy_btn: gtk::Button,
    report: RefCell<String>,
    load_id: Cell<u32>,
}

impl Ui {
    fn new(app: &adw::Application) -> Rc<Self> {
        let status = adw::StatusPage::builder()
            .icon_name("document-properties-symbolic")
            .title("Inspect a file")
            .description("Open or drop an ELF, EXE/DLL, Mach-O, APK/AAB, JAR, .deb, .rpm, AppImage, snap or any other file")
            .build();
        let spinner = gtk::Spinner::builder().spinning(true).halign(gtk::Align::Center).valign(gtk::Align::Center)
            .width_request(32).height_request(32).build();
        let scroller = gtk::ScrolledWindow::builder().vexpand(true).build();
        let stack = gtk::Stack::new();
        stack.add_named(&status, Some("empty"));
        stack.add_named(&spinner, Some("loading"));
        stack.add_named(&scroller, Some("result"));

        let title = adw::WindowTitle::new("MetaView", "");
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&title));
        let open_btn = gtk::Button::from_icon_name("document-open-symbolic");
        open_btn.set_tooltip_text(Some("Open file (Ctrl+O)"));
        let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
        copy_btn.set_tooltip_text(Some("Copy report as text"));
        copy_btn.set_sensitive(false);
        let menu = gio::Menu::new();
        menu.append(Some("About MetaView"), Some("win.about"));
        let menu_btn = gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).primary(true).tooltip_text("Main menu").build();
        header.pack_start(&open_btn);
        header.pack_end(&menu_btn);
        header.pack_end(&copy_btn);

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&stack));
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&view));
        let win = adw::ApplicationWindow::builder().application(app).title("MetaView")
            .default_width(780).default_height(760).content(&toasts).build();

        let ui = Rc::new(Ui { win, stack, scroller, toasts, title, copy_btn, report: RefCell::new(String::new()), load_id: Cell::new(0) });

        let u = ui.clone();
        open_btn.connect_clicked(move |_| u.open_dialog());
        let u = ui.clone();
        ui.copy_btn.connect_clicked(move |_| {
            u.win.clipboard().set_text(&u.report.borrow());
            u.toasts.add_toast(adw::Toast::new("Report copied to clipboard"));
        });

        // Ctrl+O
        let u = ui.clone();
        let action = gio::SimpleAction::new("open", None);
        action.connect_activate(move |_, _| u.open_dialog());
        ui.win.add_action(&action);
        app.set_accels_for_action("win.open", &["<Control>o"]);

        let u = ui.clone();
        let about = gio::SimpleAction::new("about", None);
        about.connect_activate(move |_, _| u.show_about());
        ui.win.add_action(&about);

        // Drag & drop
        let drop = gtk::DropTarget::new(gio::File::static_type(), gdk::DragAction::COPY);
        let u = ui.clone();
        drop.connect_drop(move |_, value, _, _| {
            if let Some(p) = value.get::<gio::File>().ok().and_then(|f| f.path()) {
                u.load(p);
                return true;
            }
            false
        });
        ui.win.add_controller(drop);
        ui
    }

    fn show_about(&self) {
        let dialog = adw::AboutDialog::builder()
            .application_name("MetaView")
            .application_icon("document-properties")
            .version(env!("CARGO_PKG_VERSION"))
            .comments("Inspect the metadata of executables, packages, documents, media and more.")
            .website("https://github.com/outusuke/metaview")
            .issue_url("https://github.com/outusuke/metaview/issues")
            .license_type(gtk::License::Gpl30)
            .build();
        dialog.add_acknowledgement_section(Some("Built with"), &["GTK 4 and libadwaita", "lofty", "kamadak-exif", "imagesize", "lopdf", "goblin", "ttf-parser", "x509-parser", "mp4 and matroska-demuxer", "zip, tar and cab"]);
        dialog.present(&self.win);
    }

    fn open_dialog(self: &Rc<Self>) {
        let dialog = gtk::FileDialog::builder().title("Open file").build();
        let u = self.clone();
        dialog.open(Some(&self.win), gio::Cancellable::NONE, move |res| {
            if let Some(p) = res.ok().and_then(|f| f.path()) {
                u.load(p);
            }
        });
    }

    fn load(self: &Rc<Self>, path: PathBuf) {
        if !path.is_file() {
            self.toasts.add_toast(adw::Toast::new("Not a regular file"));
            return;
        }
        let id = self.load_id.get().wrapping_add(1);
        self.load_id.set(id);
        self.stack.set_visible_child_name("loading");
        self.title.set_subtitle(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let ui = self.clone();
        glib::spawn_future_local(async move {
            let res = gio::spawn_blocking(move || analyze::analyze(&path)).await;
            if ui.load_id.get() != id { return; }
            match res {
                Ok(Ok(r)) => ui.show(r),
                Ok(Err(e)) => ui.fail(&e),
                Err(_) => ui.fail("analysis crashed"),
            }
        });
    }

    fn fail(&self, msg: &str) {
        self.stack.set_visible_child_name("empty");
        self.toasts.add_toast(adw::Toast::new(msg));
    }

    fn show(&self, report: Report) {
        let page = adw::PreferencesPage::new();
        for sec in &report.sections {
            if sec.rows.is_empty() { continue; }
            let group = adw::PreferencesGroup::builder().title(glib::markup_escape_text(&sec.title)).build();
            for (k, v) in &sec.rows {
                match v {
                    Value::Text(t) => {
                        let row = adw::ActionRow::builder().title(glib::markup_escape_text(k)).subtitle(glib::markup_escape_text(t))
                            .subtitle_selectable(true).build();
                        row.add_css_class("property");
                        group.add(&row);
                    }
                    Value::List(items) => {
                        let exp = adw::ExpanderRow::builder().title(glib::markup_escape_text(k)).build();
                        for it in items {
                            let r = adw::ActionRow::builder().title(glib::markup_escape_text(it)).title_selectable(true).build();
                            exp.add_row(&r);
                        }
                        group.add(&exp);
                    }
                }
            }
            page.add(&group);
        }
        *self.report.borrow_mut() = report.to_text();
        self.copy_btn.set_sensitive(true);
        self.scroller.set_child(Some(&page));
        self.stack.set_visible_child_name("result");
    }
}

const USAGE: &str = "usage: metaview [FILE]\n       metaview --dump [--summary] [--json] FILE...\n       metaview --install | --uninstall\n       metaview --version\n";

fn dump(args: &[String]) -> glib::ExitCode {
    let json = args.iter().any(|a| a == "--json");
    let summary = args.iter().any(|a| a == "--summary");
    let paths: Vec<&String> = args.iter().filter(|a| *a != "--json" && *a != "--summary").collect();
    if paths.is_empty() {
        eprint!("{USAGE}");
        return glib::ExitCode::from(2);
    }
    let mut out = std::io::stdout().lock();
    let mut failed = false;
    for (i, p) in paths.iter().enumerate() {
        let res = if summary { analyze::summarize(Path::new(p)) } else { analyze::analyze(Path::new(p)) };
        failed |= res.is_err();
        let text = match (&res, json) {
            (Ok(r), true) => format!("{}\n", r.to_json(p)),
            (Err(e), true) => format!("{}\n", model::json_error(p, e)),
            (Ok(r), false) if paths.len() > 1 => format!("{}==> {p} <==\n{}", if i > 0 { "\n" } else { "" }, r.to_text()),
            (Ok(r), false) => r.to_text(),
            (Err(e), false) => { eprintln!("{p}: {e}"); continue; }
        };
        // A closed pipe (`| head`) is not an error worth reporting.
        if out.write_all(text.as_bytes()).is_err() { break; }
    }
    if failed { glib::ExitCode::FAILURE } else { glib::ExitCode::SUCCESS }
}

fn main() -> glib::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--version") => { println!("metaview {}", env!("CARGO_PKG_VERSION")); return glib::ExitCode::SUCCESS; }
        Some("--help" | "-h") => { print!("{USAGE}"); return glib::ExitCode::SUCCESS; }
        Some("--dump") => return dump(&args[2..]),
        _ => {}
    }
    if args.len() == 2 && (args[1] == "--install" || args[1] == "--uninstall") {
        let r = if args[1] == "--install" { install::install() } else { install::uninstall() };
        return match r {
            Ok(()) => glib::ExitCode::SUCCESS,
            Err(e) => { eprintln!("error: {e}"); glib::ExitCode::FAILURE }
        };
    }
    let app = adw::Application::builder().application_id(APP_ID).flags(gio::ApplicationFlags::HANDLES_OPEN).build();
    app.connect_activate(|app| Ui::new(app).win.present());
    app.connect_open(|app, files, _| {
        let ui = Ui::new(app);
        ui.win.present();
        if let Some(p) = files.first().and_then(|f| f.path()) {
            ui.load(p);
        }
    });
    app.run()
}
