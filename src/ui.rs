use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use gtk4::gdk::Display;
use gtk4::glib;
use gtk4::pango::{EllipsizeMode, WrapMode};
use gtk4::prelude::*;
use gtk4::{
    Align, Application, ApplicationWindow, Box as GtkBox, Button, CssProvider, Entry, Frame,
    HeaderBar, Image, Label, Orientation, PolicyType, ScrolledWindow, Separator, Spinner, Stack,
    StackTransitionType,
};

use crate::cert::ParsedCert;
use crate::config::{PamAuthStatus, PamPkcs11Config, check_pam_status, current_username};
use crate::i18n::tr;
use crate::pkcs11_backend::{Pkcs11ScanResult, TokenCertificate, scan_smartcards};
use crate::storage::{
    EnrolledCardEntry, invoke_pkexec_enroll, invoke_pkexec_remove, load_enrolled_cards_for_user,
};
use crate::trf;

const WINDOW_WIDTH: i32 = 740;
const WINDOW_HEIGHT: i32 = 580;

const APP_CSS: &str = r#"
.status-card {
    border-radius: 10px;
    padding: 14px 18px;
    border: 1px solid alpha(currentColor, 0.15);
    background-color: alpha(currentColor, 0.03);
}
.status-card-active {
    border-radius: 10px;
    padding: 14px 18px;
    border: 2px solid #2ec27e;
    background-color: alpha(#2ec27e, 0.08);
}
.status-card-warning {
    border-radius: 10px;
    padding: 14px 18px;
    border: 1px solid #e5a50a;
    background-color: alpha(#e5a50a, 0.08);
}
.enrolled-row {
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
    border: 1px solid alpha(currentColor, 0.14);
    background-color: alpha(currentColor, 0.02);
}
.enrolled-row-inserted {
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
    border: 2px solid #2ec27e;
    background-color: alpha(#2ec27e, 0.07);
}
.badge-green {
    background-color: #2ec27e;
    color: #ffffff;
    border-radius: 6px;
    padding: 2px 8px;
    font-weight: bold;
    font-size: 0.85em;
}
.badge-blue {
    background-color: #3584e4;
    color: #ffffff;
    border-radius: 6px;
    padding: 2px 8px;
    font-weight: bold;
    font-size: 0.85em;
}
.badge-amber {
    background-color: #e5a50a;
    color: #ffffff;
    border-radius: 6px;
    padding: 2px 8px;
    font-weight: bold;
    font-size: 0.85em;
}
.monospace-hash {
    font-family: monospace;
    font-size: 0.9em;
    opacity: 0.85;
}
.section-title {
    font-weight: bold;
    font-size: 1.1em;
}
"#;

pub enum UiEvent {
    PcscStateChanged,
    ScanCompleted {
        config: PamPkcs11Config,
        pam_status: PamAuthStatus,
        username: String,
        enrolled: Vec<EnrolledCardEntry>,
        scan: Pkcs11ScanResult,
    },
    EnrollFinished {
        result: Result<String, String>,
    },
    RemoveFinished {
        result: Result<String, String>,
    },
}

type UiEventHandler = Rc<dyn Fn(UiEvent)>;

thread_local! {
    static UI_EVENT_HANDLER: RefCell<Option<UiEventHandler>> = const { RefCell::new(None) };
}

fn dispatch_ui_event(ev: UiEvent) {
    glib::MainContext::default().invoke(move || {
        let handler = UI_EVENT_HANDLER.with(|cell| cell.borrow().clone());
        if let Some(h) = handler {
            h(ev);
        }
    });
}

#[derive(Clone)]
struct EnrollCandidate {
    token_label: String,
    reader_description: String,
    cert: TokenCertificate,
    already_enrolled: bool,
}

struct AppState {
    config: PamPkcs11Config,
    username: String,
    selected_candidate: Option<EnrollCandidate>,
    busy: bool,
    scanning: bool,
}

pub fn build_ui(app: &Application) {
    load_css_and_icons();

    let initial_cfg = PamPkcs11Config::load();
    let username = current_username();

    let state = Rc::new(RefCell::new(AppState {
        config: initial_cfg.clone(),
        username: username.clone(),
        selected_candidate: None,
        busy: false,
        scanning: false,
    }));

    // Main Window: resizable without maximum size constraints so it adapts to tiling WMs
    let window = ApplicationWindow::builder()
        .application(app)
        .title(tr("Smartcard Login"))
        .icon_name("smartcard-login-enrollment")
        .default_width(WINDOW_WIDTH)
        .default_height(WINDOW_HEIGHT)
        .resizable(true)
        .build();

    let header = HeaderBar::new();
    let title_box = GtkBox::new(Orientation::Vertical, 2);
    title_box.set_valign(Align::Center);
    let title_lbl = Label::new(Some(&tr("Smartcard Authentication")));
    title_lbl.add_css_class("title");
    title_lbl.set_ellipsize(EllipsizeMode::End);
    title_lbl.set_max_width_chars(50);

    let subtitle_lbl = Label::new(Some(&trf!(
        "User: {0} • {1}",
        username,
        initial_cfg.module_description
    )));
    subtitle_lbl.add_css_class("subtitle");
    subtitle_lbl.add_css_class("dim-label");
    subtitle_lbl.set_ellipsize(EllipsizeMode::End);
    subtitle_lbl.set_max_width_chars(60);

    title_box.append(&title_lbl);
    title_box.append(&subtitle_lbl);
    header.set_title_widget(Some(&title_box));

    let refresh_btn = Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some(&tr("Rescan readers and smartcards")));
    header.pack_end(&refresh_btn);

    let scan_spinner = Spinner::new();
    header.pack_end(&scan_spinner);

    window.set_titlebar(Some(&header));

    // Root Stack: fixed homogeneous size so switching pages never alters geometry
    let stack = Stack::new();
    stack.set_transition_type(StackTransitionType::SlideLeftRight);
    stack.set_transition_duration(200);
    stack.set_hhomogeneous(true);
    stack.set_vhomogeneous(true);

    // ==================== PAGE 1: MAIN OVERVIEW ====================
    let main_scroll = ScrolledWindow::builder()
        .hscrollbar_policy(PolicyType::Never)
        .vscrollbar_policy(PolicyType::Automatic)
        .propagate_natural_width(false)
        .propagate_natural_height(false)
        .hexpand(true)
        .vexpand(true)
        .build();

    let main_vbox = GtkBox::new(Orientation::Vertical, 16);
    main_vbox.set_margin_top(18);
    main_vbox.set_margin_bottom(22);
    main_vbox.set_margin_start(24);
    main_vbox.set_margin_end(24);

    // 1. PAM & PKCS#11 Status Banner
    let pam_banner_box = GtkBox::new(Orientation::Horizontal, 12);
    pam_banner_box.add_css_class("status-card");
    let pam_icon = Image::from_icon_name("security-high-symbolic");
    pam_icon.set_pixel_size(32);
    let pam_text_box = GtkBox::new(Orientation::Vertical, 4);
    pam_text_box.set_hexpand(true);
    let pam_title_lbl = Label::new(Some(&tr("PAM Configuration Status (pam_pkcs11)")));
    pam_title_lbl.set_halign(Align::Start);
    pam_title_lbl.add_css_class("heading");
    pam_title_lbl.set_ellipsize(EllipsizeMode::End);
    pam_title_lbl.set_max_width_chars(65);

    let pam_detail_lbl = Label::new(Some(&tr("Checking status...")));
    pam_detail_lbl.set_halign(Align::Start);
    pam_detail_lbl.set_wrap(true);
    pam_detail_lbl.set_wrap_mode(WrapMode::WordChar);
    pam_detail_lbl.set_max_width_chars(65);
    pam_detail_lbl.set_xalign(0.0);
    pam_detail_lbl.add_css_class("dim-label");

    pam_text_box.append(&pam_title_lbl);
    pam_text_box.append(&pam_detail_lbl);
    pam_banner_box.append(&pam_icon);
    pam_banner_box.append(&pam_text_box);
    main_vbox.append(&pam_banner_box);

    // Feedback notification bar (hidden by default)
    let feedback_box = GtkBox::new(Orientation::Horizontal, 10);
    feedback_box.add_css_class("status-card");
    feedback_box.set_visible(false);
    let feedback_lbl = Label::new(None);
    feedback_lbl.set_halign(Align::Start);
    feedback_lbl.set_hexpand(true);
    feedback_lbl.set_wrap(true);
    feedback_lbl.set_wrap_mode(WrapMode::WordChar);
    feedback_lbl.set_max_width_chars(62);
    feedback_lbl.set_xalign(0.0);
    let feedback_close_btn = Button::from_icon_name("window-close-symbolic");
    feedback_close_btn.add_css_class("flat");
    {
        let fb_clone = feedback_box.clone();
        feedback_close_btn.connect_clicked(move |_| {
            fb_clone.set_visible(false);
        });
    }
    feedback_box.append(&feedback_lbl);
    feedback_box.append(&feedback_close_btn);
    main_vbox.append(&feedback_box);

    // 2. Enrolled Smartcards Section
    let enrolled_header_box = GtkBox::new(Orientation::Horizontal, 8);
    let enrolled_title = Label::new(Some(&trf!("Enrolled smartcards for user \"{0}\"", username)));
    enrolled_title.add_css_class("section-title");
    enrolled_title.set_halign(Align::Start);
    enrolled_title.set_hexpand(true);
    enrolled_title.set_ellipsize(EllipsizeMode::End);
    let enrolled_count_lbl = Label::new(Some(&tr("0 enrolled")));
    enrolled_count_lbl.add_css_class("dim-label");
    enrolled_header_box.append(&enrolled_title);
    enrolled_header_box.append(&enrolled_count_lbl);
    main_vbox.append(&enrolled_header_box);

    let enrolled_container = GtkBox::new(Orientation::Vertical, 6);
    main_vbox.append(&enrolled_container);

    let sep = Separator::new(Orientation::Horizontal);
    sep.set_margin_top(4);
    sep.set_margin_bottom(4);
    main_vbox.append(&sep);

    // 3. Live Reader / Detected Smartcards Section
    let reader_header_box = GtkBox::new(Orientation::Horizontal, 8);
    let reader_title = Label::new(Some(&tr("Smartcard detected in reader")));
    reader_title.add_css_class("section-title");
    reader_title.set_halign(Align::Start);
    reader_title.set_hexpand(true);
    reader_title.set_ellipsize(EllipsizeMode::End);
    let reader_status_lbl = Label::new(Some(&tr("Scanning readers...")));
    reader_status_lbl.add_css_class("dim-label");
    reader_status_lbl.set_ellipsize(EllipsizeMode::End);
    reader_status_lbl.set_max_width_chars(35);
    reader_header_box.append(&reader_title);
    reader_header_box.append(&reader_status_lbl);
    main_vbox.append(&reader_header_box);

    let detected_container = GtkBox::new(Orientation::Vertical, 10);
    main_vbox.append(&detected_container);

    main_scroll.set_child(Some(&main_vbox));
    stack.add_named(&main_scroll, Some("main_page"));

    // ==================== PAGE 2: ENROLL CONFIRMATION (POLKIT ONLY) ====================
    let enroll_scroll = ScrolledWindow::builder()
        .hscrollbar_policy(PolicyType::Never)
        .vscrollbar_policy(PolicyType::Automatic)
        .propagate_natural_width(false)
        .propagate_natural_height(false)
        .hexpand(true)
        .vexpand(true)
        .build();

    let enroll_vbox = GtkBox::new(Orientation::Vertical, 16);
    enroll_vbox.set_margin_top(24);
    enroll_vbox.set_margin_bottom(24);
    enroll_vbox.set_margin_start(40);
    enroll_vbox.set_margin_end(40);
    enroll_vbox.set_valign(Align::Center);

    let enroll_icon = Image::from_icon_name("smartcard-login-enrollment");
    enroll_icon.set_pixel_size(72);
    enroll_icon.set_margin_bottom(6);
    enroll_vbox.append(&enroll_icon);

    let enroll_heading = Label::new(Some(&tr("Smartcard Enrollment")));
    enroll_heading.add_css_class("title-2");
    enroll_vbox.append(&enroll_heading);

    let enroll_cert_summary = Label::new(None);
    enroll_cert_summary.set_wrap(true);
    enroll_cert_summary.set_wrap_mode(WrapMode::WordChar);
    enroll_cert_summary.set_max_width_chars(60);
    enroll_cert_summary.set_justify(gtk4::Justification::Center);
    enroll_vbox.append(&enroll_cert_summary);

    // Form frame (no PIN field here: Polkit requests authentication once)
    let form_frame = Frame::new(None);
    let form_box = GtkBox::new(Orientation::Vertical, 12);
    form_box.set_margin_top(16);
    form_box.set_margin_bottom(16);
    form_box.set_margin_start(16);
    form_box.set_margin_end(16);

    let label_field_title = Label::new(Some(&tr("Descriptive card name (optional):")));
    label_field_title.set_halign(Align::Start);
    let custom_label_entry = Entry::new();
    custom_label_entry.set_placeholder_text(Some(&tr(
        "e.g. Personal Smartcard, Office ID Card...",
    )));
    form_box.append(&label_field_title);
    form_box.append(&custom_label_entry);

    let polkit_hint_lbl = Label::new(Some(&tr(
        "Authentication will be requested once via Polkit to save the configuration.",
    )));
    polkit_hint_lbl.set_halign(Align::Start);
    polkit_hint_lbl.set_wrap(true);
    polkit_hint_lbl.set_wrap_mode(WrapMode::WordChar);
    polkit_hint_lbl.set_max_width_chars(58);
    polkit_hint_lbl.set_xalign(0.0);
    polkit_hint_lbl.add_css_class("dim-label");
    form_box.append(&polkit_hint_lbl);

    let enroll_status_lbl = Label::new(None);
    enroll_status_lbl.set_wrap(true);
    enroll_status_lbl.set_wrap_mode(WrapMode::WordChar);
    enroll_status_lbl.set_max_width_chars(58);
    enroll_status_lbl.set_xalign(0.0);
    enroll_status_lbl.set_halign(Align::Start);
    enroll_status_lbl.set_visible(false);
    form_box.append(&enroll_status_lbl);

    form_frame.set_child(Some(&form_box));
    enroll_vbox.append(&form_frame);

    // Buttons row
    let enroll_btn_row = GtkBox::new(Orientation::Horizontal, 12);
    enroll_btn_row.set_halign(Align::End);

    let cancel_enroll_btn = Button::with_label(&tr("Cancel"));
    let confirm_enroll_btn = Button::with_label(&tr("Enroll"));
    confirm_enroll_btn.add_css_class("suggested-action");

    enroll_btn_row.append(&cancel_enroll_btn);
    enroll_btn_row.append(&confirm_enroll_btn);
    enroll_vbox.append(&enroll_btn_row);

    enroll_scroll.set_child(Some(&enroll_vbox));
    stack.add_named(&enroll_scroll, Some("enroll_page"));

    window.set_child(Some(&stack));

    // Helper closure to trigger a background scan
    let trigger_scan = {
        let state = state.clone();
        let scan_spinner = scan_spinner.clone();
        let refresh_btn = refresh_btn.clone();
        Rc::new(move || {
            let base_cfg = {
                let mut st = state.borrow_mut();
                if st.busy || st.scanning {
                    return;
                }
                st.scanning = true;
                st.config.clone()
            };
            scan_spinner.set_visible(true);
            scan_spinner.start();
            refresh_btn.set_sensitive(false);
            thread::spawn(move || {
                let config = base_cfg.reload();
                let pam_status = check_pam_status(&config);
                let username = config.target_user.clone().unwrap_or_else(current_username);
                let enrolled = load_enrolled_cards_for_user(&config, &username);
                let scan = scan_smartcards(&config.module_path);
                dispatch_ui_event(UiEvent::ScanCompleted {
                    config,
                    pam_status,
                    username,
                    enrolled,
                    scan,
                });
            });
        })
    };

    // Connect refresh button
    {
        let trigger_scan = trigger_scan.clone();
        refresh_btn.connect_clicked(move |_| {
            trigger_scan();
        });
    }

    // Connect cancel button on enroll page
    {
        let stack = stack.clone();
        let enroll_status_lbl = enroll_status_lbl.clone();
        cancel_enroll_btn.connect_clicked(move |_| {
            enroll_status_lbl.set_visible(false);
            stack.set_visible_child_name("main_page");
        });
    }

    // Connect confirm enroll button (and Enter key in custom label entry)
    let start_enroll_action = {
        let state = state.clone();
        let custom_label_entry = custom_label_entry.clone();
        let enroll_status_lbl = enroll_status_lbl.clone();
        let confirm_enroll_btn = confirm_enroll_btn.clone();
        let cancel_enroll_btn = cancel_enroll_btn.clone();
        let scan_spinner = scan_spinner.clone();

        Rc::new(move || {
            let (candidate, username, cfg_for_enroll, is_busy) = {
                let st = state.borrow();
                (
                    st.selected_candidate.clone(),
                    st.username.clone(),
                    st.config.clone(),
                    st.busy,
                )
            };
            if is_busy {
                return;
            }
            let Some(cand) = candidate else {
                return;
            };

            let custom_label = custom_label_entry.text().to_string();

            state.borrow_mut().busy = true;
            confirm_enroll_btn.set_sensitive(false);
            cancel_enroll_btn.set_sensitive(false);
            scan_spinner.set_visible(true);
            scan_spinner.start();

            enroll_status_lbl.set_markup(&format!(
                "<span>{}</span>",
                glib::markup_escape_text(&tr(
                    "Authorizing and saving configuration via Polkit..."
                ))
            ));
            enroll_status_lbl.set_visible(true);

            thread::spawn(move || {
                let pem_str = cand.cert.parsed.to_pem();
                match invoke_pkexec_enroll(
                    &cfg_for_enroll,
                    &username,
                    &cand.cert.parsed.sha1_colon,
                    &custom_label,
                    &cand.token_label,
                    Some(&pem_str),
                ) {
                    Ok(()) => {
                        dispatch_ui_event(UiEvent::EnrollFinished {
                            result: Ok(trf!(
                                "Smartcard \"{0}\" enrolled successfully for user {1}!",
                                cand.cert.parsed.subject_cn,
                                username
                            )),
                        });
                    }
                    Err(e) => {
                        dispatch_ui_event(UiEvent::EnrollFinished { result: Err(e) });
                    }
                }
            });
        })
    };

    {
        let start_enroll_action = start_enroll_action.clone();
        confirm_enroll_btn.connect_clicked(move |_| {
            start_enroll_action();
        });
    }
    {
        let start_enroll_action = start_enroll_action.clone();
        custom_label_entry.connect_activate(move |_| {
            start_enroll_action();
        });
    }

    // Start background PC/SC reader & card hotplug monitor
    let stop_hotplug = Arc::new(AtomicBool::new(false));
    start_pcsc_hotplug_monitor(stop_hotplug.clone());

    let stop_on_close = stop_hotplug.clone();
    window.connect_close_request(move |_| {
        stop_on_close.store(true, Ordering::SeqCst);
        UI_EVENT_HANDLER.with(|cell| {
            *cell.borrow_mut() = None;
        });
        glib::Propagation::Proceed
    });

    // Event-driven UI dispatcher invoked directly from worker threads via glib::MainContext
    {
        let state = state.clone();
        let trigger_scan = trigger_scan.clone();
        let scan_spinner = scan_spinner.clone();
        let refresh_btn = refresh_btn.clone();
        let subtitle_lbl = subtitle_lbl.clone();
        let pam_banner_box = pam_banner_box.clone();
        let pam_detail_lbl = pam_detail_lbl.clone();
        let enrolled_count_lbl = enrolled_count_lbl.clone();
        let enrolled_container = enrolled_container.clone();
        let reader_status_lbl = reader_status_lbl.clone();
        let detected_container = detected_container.clone();
        let stack = stack.clone();
        let enroll_cert_summary = enroll_cert_summary.clone();
        let custom_label_entry = custom_label_entry.clone();
        let enroll_status_lbl = enroll_status_lbl.clone();
        let confirm_enroll_btn = confirm_enroll_btn.clone();
        let cancel_enroll_btn = cancel_enroll_btn.clone();
        let feedback_box = feedback_box.clone();
        let feedback_lbl = feedback_lbl.clone();

        let handler: UiEventHandler = Rc::new(move |ev| match ev {
                    UiEvent::PcscStateChanged => {
                        trigger_scan();
                    }
                    UiEvent::ScanCompleted {
                        config,
                        pam_status,
                        username,
                        enrolled,
                        scan,
                    } => {
                        {
                            let mut st = state.borrow_mut();
                            st.scanning = false;
                            st.config = config.clone();
                            st.username = username.clone();
                        }
                        scan_spinner.stop();
                        scan_spinner.set_visible(false);
                        refresh_btn.set_sensitive(true);

                        subtitle_lbl.set_text(&trf!(
                            "User: {0} • {1}",
                            username,
                            config.module_description
                        ));

                        // Update PAM status banner
                        pam_banner_box.remove_css_class("status-card");
                        pam_banner_box.remove_css_class("status-card-active");
                        pam_banner_box.remove_css_class("status-card-warning");
                        if pam_status.is_any_enabled() {
                            pam_banner_box.add_css_class("status-card-active");
                        } else {
                            pam_banner_box.add_css_class("status-card-warning");
                        }
                        pam_detail_lbl.set_text(&trf!(
                            "{0}\nMapping file: {1}",
                            pam_status.summary_text(),
                            config.digest_mapfile.display()
                        ));

                        let mut live_certs_by_sha1 = std::collections::HashMap::new();
                        for card in &scan.cards {
                            for tc in &card.certificates {
                                live_certs_by_sha1
                                    .insert(tc.parsed.sha1_colon.to_uppercase(), (card, tc));
                            }
                        }

                        // Rebuild Enrolled Cards List
                        clear_box(&enrolled_container);
                        let count_text = if enrolled.len() == 1 {
                            tr("1 enrolled card")
                        } else {
                            trf!("{0} enrolled cards", enrolled.len())
                        };
                        enrolled_count_lbl.set_text(&count_text);

                        if enrolled.is_empty() {
                            let empty_frame = GtkBox::new(Orientation::Vertical, 6);
                            empty_frame.add_css_class("status-card");
                            let empty_lbl = Label::new(Some(&tr(
                                "No smartcards enrolled for this user.\nInsert a smartcard into the reader below to link it to your account.",
                            )));
                            empty_lbl.add_css_class("dim-label");
                            empty_lbl.set_halign(Align::Start);
                            empty_lbl.set_wrap(true);
                            empty_lbl.set_wrap_mode(WrapMode::WordChar);
                            empty_lbl.set_max_width_chars(65);
                            empty_lbl.set_xalign(0.0);
                            empty_frame.append(&empty_lbl);
                            enrolled_container.append(&empty_frame);
                        } else {
                            for entry in &enrolled {
                                let live_match = live_certs_by_sha1
                                    .get(&entry.sha1_colon.to_uppercase())
                                    .copied();
                                let is_currently_inserted = live_match.is_some();

                                let row_box = GtkBox::new(Orientation::Horizontal, 14);
                                if is_currently_inserted {
                                    row_box.add_css_class("enrolled-row-inserted");
                                } else {
                                    row_box.add_css_class("enrolled-row");
                                }

                                let icon = Image::from_icon_name("auth-smartcard-symbolic");
                                icon.set_pixel_size(36);
                                row_box.append(&icon);

                                let info_vbox = GtkBox::new(Orientation::Vertical, 4);
                                info_vbox.set_hexpand(true);

                                let top_hbox = GtkBox::new(Orientation::Horizontal, 8);
                                let resolved_cert: Option<&ParsedCert> = entry
                                    .cert
                                    .as_ref()
                                    .or_else(|| live_match.map(|(_, tc)| &tc.parsed));

                                let title_str = if let Some(lbl) = &entry.custom_label {
                                    lbl.clone()
                                } else if let Some(c) = resolved_cert {
                                    format!("{} — {}", c.subject_cn, c.purpose_label)
                                } else {
                                    entry.display_title()
                                };

                                let title_label = Label::new(None);
                                title_label.set_markup(&format!(
                                    "<b>{}</b>",
                                    glib::markup_escape_text(&title_str)
                                ));
                                title_label.set_halign(Align::Start);
                                title_label.set_ellipsize(EllipsizeMode::End);
                                title_label.set_max_width_chars(44);
                                top_hbox.append(&title_label);

                                if is_currently_inserted {
                                    let badge = Label::new(Some(&tr("Inserted in reader")));
                                    badge.add_css_class("badge-green");
                                    top_hbox.append(&badge);
                                }
                                if let Some(c) = resolved_cert {
                                    if c.is_expired {
                                        let exp_badge = Label::new(Some(&tr("Certificate Expired")));
                                        exp_badge.add_css_class("badge-amber");
                                        top_hbox.append(&exp_badge);
                                    }
                                }
                                info_vbox.append(&top_hbox);

                                if let Some(c) = resolved_cert {
                                    let mut meta_parts = Vec::new();
                                    meta_parts.push(trf!("Holder: {0}", c.subject_cn));
                                    if let Some(cf) = &c.subject_serial {
                                        meta_parts.push(trf!("ID: {0}", cf));
                                    }
                                    if let Some(org) = &c.organization {
                                        meta_parts.push(org.clone());
                                    }
                                    let meta_lbl = Label::new(Some(&meta_parts.join(" • ")));
                                    meta_lbl.set_halign(Align::Start);
                                    meta_lbl.set_wrap(true);
                                    meta_lbl.set_wrap_mode(WrapMode::WordChar);
                                    meta_lbl.set_max_width_chars(56);
                                    meta_lbl.set_xalign(0.0);
                                    info_vbox.append(&meta_lbl);

                                    let validity_lbl = Label::new(Some(&trf!(
                                        "Issuer: {0} • Serial: {1} • Validity: {2} → {3}",
                                        c.issuer_cn,
                                        c.cert_serial_hex,
                                        c.not_before,
                                        c.not_after
                                    )));
                                    validity_lbl.set_halign(Align::Start);
                                    validity_lbl.set_wrap(true);
                                    validity_lbl.set_wrap_mode(WrapMode::WordChar);
                                    validity_lbl.set_max_width_chars(56);
                                    validity_lbl.set_xalign(0.0);
                                    validity_lbl.add_css_class("dim-label");
                                    info_vbox.append(&validity_lbl);
                                }

                                let sha_text = if let Some(date) = &entry.enrolled_at {
                                    trf!("SHA-256: {0} • Enrolled on: {1}", entry.sha1_colon, date)
                                } else {
                                    trf!("SHA-256: {0}", entry.sha1_colon)
                                };
                                let sha_lbl = Label::new(Some(&sha_text));
                                sha_lbl.set_halign(Align::Start);
                                sha_lbl.set_ellipsize(EllipsizeMode::End);
                                sha_lbl.set_max_width_chars(62);
                                sha_lbl.set_xalign(0.0);
                                sha_lbl.add_css_class("monospace-hash");
                                info_vbox.append(&sha_lbl);

                                row_box.append(&info_vbox);

                                // Remove button
                                let remove_btn = Button::from_icon_name("user-trash-symbolic");
                                remove_btn.set_valign(Align::Center);
                                remove_btn.add_css_class("destructive-action");
                                remove_btn.set_tooltip_text(Some(&tr(
                                    "Remove this smartcard from PAM login",
                                )));

                                {
                                    let state_rm = state.clone();
                                    let sha1_to_remove = entry.sha1_colon.clone();
                                    let user_to_remove = entry.username.clone();
                                    let scan_spinner_rm = scan_spinner.clone();
                                    remove_btn.connect_clicked(move |btn| {
                                        let cfg_for_remove = {
                                            let mut st = state_rm.borrow_mut();
                                            if st.busy {
                                                return;
                                            }
                                            st.busy = true;
                                            st.config.clone()
                                        };
                                        btn.set_sensitive(false);
                                        scan_spinner_rm.set_visible(true);
                                        scan_spinner_rm.start();

                                        let sha1 = sha1_to_remove.clone();
                                        let usr = user_to_remove.clone();
                                        thread::spawn(move || {
                                            let res =
                                                invoke_pkexec_remove(&cfg_for_remove, &usr, &sha1)
                                                    .map(|()| {
                                                        trf!(
                                                            "Smartcard ({0}) successfully removed from user {1}.",
                                                            sha1,
                                                            usr
                                                        )
                                                    });
                                            dispatch_ui_event(UiEvent::RemoveFinished { result: res });
                                        });
                                    });
                                }

                                row_box.append(&remove_btn);
                                enrolled_container.append(&row_box);
                            }
                        }

                        // Rebuild Detected Smartcards / Reader Section
                        clear_box(&detected_container);
                        if !scan.module_loaded {
                            reader_status_lbl.set_text(&tr("PKCS#11 module error"));
                            let err_box = GtkBox::new(Orientation::Vertical, 6);
                            err_box.add_css_class("status-card-warning");
                            let fallback_err = tr("PKCS#11 module unavailable");
                            let err_lbl = Label::new(Some(
                                scan.module_error.as_deref().unwrap_or(&fallback_err),
                            ));
                            err_lbl.set_halign(Align::Start);
                            err_lbl.set_wrap(true);
                            err_lbl.set_wrap_mode(WrapMode::WordChar);
                            err_lbl.set_max_width_chars(64);
                            err_lbl.set_xalign(0.0);
                            err_box.append(&err_lbl);
                            detected_container.append(&err_box);
                        } else if scan.reader_slots_count == 0 {
                            reader_status_lbl.set_text(&tr("No reader connected"));
                            let empty_box = GtkBox::new(Orientation::Vertical, 10);
                            empty_box.add_css_class("status-card");
                            empty_box.set_halign(Align::Fill);
                            let icon = Image::from_icon_name("auth-smartcard-symbolic");
                            icon.set_pixel_size(48);
                            icon.add_css_class("dim-label");
                            let lbl = Label::new(Some(&tr(
                                "No smartcard reader detected.\nConnect a USB PC/SC reader to enroll a smartcard.",
                            )));
                            lbl.set_justify(gtk4::Justification::Center);
                            lbl.set_wrap(true);
                            lbl.set_max_width_chars(62);
                            lbl.add_css_class("dim-label");
                            empty_box.append(&icon);
                            empty_box.append(&lbl);
                            detected_container.append(&empty_box);
                        } else if scan.cards.is_empty() {
                            reader_status_lbl.set_text(&trf!(
                                "{0} active reader(s) — Waiting for card",
                                scan.reader_slots_count
                            ));
                            let wait_box = GtkBox::new(Orientation::Vertical, 10);
                            wait_box.add_css_class("status-card");
                            let icon = Image::from_icon_name("auth-smartcard-symbolic");
                            icon.set_pixel_size(48);
                            icon.add_css_class("dim-label");
                            let lbl = Label::new(Some(&tr(
                                "Smartcard reader ready.\nInsert a smartcard into the reader to read its certificates and enroll it.",
                            )));
                            lbl.set_justify(gtk4::Justification::Center);
                            lbl.set_wrap(true);
                            lbl.set_max_width_chars(62);
                            lbl.add_css_class("dim-label");
                            wait_box.append(&icon);
                            wait_box.append(&lbl);
                            detected_container.append(&wait_box);
                        } else {
                            reader_status_lbl.set_text(&trf!(
                                "{0} smartcard(s) inserted",
                                scan.cards.len()
                            ));

                            let enrolled_sha1s: std::collections::HashSet<String> = enrolled
                                .iter()
                                .map(|e| e.sha1_colon.to_uppercase())
                                .collect();

                            for card in &scan.cards {
                                let card_frame = GtkBox::new(Orientation::Vertical, 10);
                                card_frame.add_css_class("status-card");

                                let header_line = Label::new(None);
                                header_line.set_halign(Align::Start);
                                header_line.set_wrap(true);
                                header_line.set_wrap_mode(WrapMode::WordChar);
                                header_line.set_max_width_chars(64);
                                header_line.set_xalign(0.0);
                                header_line.set_markup(&trf!(
                                    "<b>Reader (Slot {0}):</b> {1}   •   <b>Token:</b> {2} — {3} {4} (Serial: {5})",
                                    card.slot_id,
                                    glib::markup_escape_text(&card.reader_description),
                                    glib::markup_escape_text(&card.token_label),
                                    glib::markup_escape_text(&card.manufacturer),
                                    glib::markup_escape_text(&card.model),
                                    glib::markup_escape_text(&card.token_serial),
                                ));
                                card_frame.append(&header_line);

                                if card.pin_locked {
                                    let locked_lbl = Label::new(Some(&tr(
                                        "⚠ Warning: this smartcard's PIN is LOCKED.",
                                    )));
                                    locked_lbl.set_halign(Align::Start);
                                    locked_lbl.set_wrap(true);
                                    locked_lbl.set_max_width_chars(62);
                                    locked_lbl.set_xalign(0.0);
                                    card_frame.append(&locked_lbl);
                                } else if card.pin_final_try {
                                    let warn_lbl = Label::new(Some(&tr(
                                        "⚠ Warning: only ONE PIN attempt remaining before the card is locked!",
                                    )));
                                    warn_lbl.set_halign(Align::Start);
                                    warn_lbl.set_wrap(true);
                                    warn_lbl.set_max_width_chars(62);
                                    warn_lbl.set_xalign(0.0);
                                    card_frame.append(&warn_lbl);
                                } else if card.pin_count_low {
                                    let warn_lbl = Label::new(Some(&tr(
                                        "⚠ Warning: low remaining PIN attempts (previous incorrect attempt).",
                                    )));
                                    warn_lbl.set_halign(Align::Start);
                                    warn_lbl.set_wrap(true);
                                    warn_lbl.set_max_width_chars(62);
                                    warn_lbl.set_xalign(0.0);
                                    card_frame.append(&warn_lbl);
                                }

                                if card.certificates.is_empty() {
                                    let no_cert_lbl = Label::new(Some(&tr(
                                        "No X.509 certificates found on this smartcard.",
                                    )));
                                    no_cert_lbl.set_halign(Align::Start);
                                    no_cert_lbl.add_css_class("dim-label");
                                    card_frame.append(&no_cert_lbl);
                                } else {
                                    let na_str = tr("N/A");
                                    for tc in &card.certificates {
                                        let is_already_enrolled = enrolled_sha1s
                                            .contains(&tc.parsed.sha1_colon.to_uppercase());

                                        let cert_row = GtkBox::new(Orientation::Horizontal, 12);
                                        cert_row.add_css_class("enrolled-row");

                                        let cert_info_box = GtkBox::new(Orientation::Vertical, 4);
                                        cert_info_box.set_hexpand(true);

                                        let badge_row = GtkBox::new(Orientation::Horizontal, 8);
                                        let cn_lbl = Label::new(None);
                                        cn_lbl.set_markup(&format!(
                                            "<b>{}</b>",
                                            glib::markup_escape_text(&tc.parsed.subject_cn)
                                        ));
                                        cn_lbl.set_halign(Align::Start);
                                        cn_lbl.set_ellipsize(EllipsizeMode::End);
                                        cn_lbl.set_max_width_chars(30);
                                        badge_row.append(&cn_lbl);

                                        let purpose_badge =
                                            Label::new(Some(&tc.parsed.purpose_label));
                                        if tc.parsed.is_auth_cert {
                                            purpose_badge.add_css_class("badge-blue");
                                        } else {
                                            purpose_badge.add_css_class("badge-amber");
                                        }
                                        badge_row.append(&purpose_badge);

                                        if is_already_enrolled {
                                            let enrolled_badge =
                                                Label::new(Some(&tr("Already enrolled")));
                                            enrolled_badge.add_css_class("badge-green");
                                            badge_row.append(&enrolled_badge);
                                        }
                                        cert_info_box.append(&badge_row);

                                        let p11_lbl = if tc.pkcs11_label.is_empty() {
                                            &na_str
                                        } else {
                                            &tc.pkcs11_label
                                        };
                                        let p11_id = if tc.pkcs11_id_hex.is_empty() {
                                            &na_str
                                        } else {
                                            &tc.pkcs11_id_hex
                                        };

                                        let sub_lbl = Label::new(Some(&trf!(
                                            "PKCS#11 Object: {0} (ID: {1}) • Issuer: {2}\nExpires: {3} • SHA-256: {4}",
                                            p11_lbl,
                                            p11_id,
                                            tc.parsed.issuer_cn,
                                            tc.parsed.not_after,
                                            tc.parsed.sha1_colon
                                        )));
                                        sub_lbl.set_halign(Align::Start);
                                        sub_lbl.set_wrap(true);
                                        sub_lbl.set_wrap_mode(WrapMode::WordChar);
                                        sub_lbl.set_max_width_chars(48);
                                        sub_lbl.set_xalign(0.0);
                                        sub_lbl.add_css_class("dim-label");
                                        cert_info_box.append(&sub_lbl);

                                        cert_row.append(&cert_info_box);

                                        let action_btn = if is_already_enrolled {
                                            let b = Button::with_label(&tr("Update Label..."));
                                            b.set_valign(Align::Center);
                                            b
                                        } else {
                                            let b = Button::with_label(&tr("Enroll Smartcard..."));
                                            b.add_css_class("suggested-action");
                                            b.set_valign(Align::Center);
                                            b
                                        };

                                        {
                                            let state_en = state.clone();
                                            let stack_en = stack.clone();
                                            let enroll_cert_summary = enroll_cert_summary.clone();
                                            let custom_label_entry = custom_label_entry.clone();
                                            let enroll_status_lbl = enroll_status_lbl.clone();
                                            let confirm_btn_en = confirm_enroll_btn.clone();
                                            let candidate = EnrollCandidate {
                                                token_label: card.token_label.clone(),
                                                reader_description: card.reader_description.clone(),
                                                cert: tc.clone(),
                                                already_enrolled: is_already_enrolled,
                                            };

                                            action_btn.connect_clicked(move |_| {
                                                state_en.borrow_mut().selected_candidate =
                                                    Some(candidate.clone());
                                                confirm_btn_en.set_label(&if candidate
                                                    .already_enrolled
                                                {
                                                    tr("Update Label")
                                                } else {
                                                    tr("Enroll")
                                                });
                                                enroll_cert_summary.set_markup(&trf!(
                                                    "<b>Holder:</b> {0}\n<b>Certificate Type:</b> {1}\n<b>Reader:</b> {2} ({3})\n<span font_family='monospace' size='small'>SHA-256: {4}</span>",
                                                    glib::markup_escape_text(
                                                        &candidate.cert.parsed.subject_cn
                                                    ),
                                                    glib::markup_escape_text(
                                                        &candidate.cert.parsed.purpose_label
                                                    ),
                                                    glib::markup_escape_text(
                                                        &candidate.reader_description
                                                    ),
                                                    glib::markup_escape_text(
                                                        &candidate.token_label
                                                    ),
                                                    glib::markup_escape_text(
                                                        &candidate.cert.parsed.sha1_colon
                                                    ),
                                                ));
                                                custom_label_entry.set_text(&format!(
                                                    "{} ({})",
                                                    candidate.cert.parsed.subject_cn,
                                                    candidate.cert.parsed.purpose_label
                                                ));
                                                enroll_status_lbl.set_visible(false);
                                                stack_en.set_visible_child_name("enroll_page");
                                                custom_label_entry.grab_focus();
                                            });
                                        }

                                        cert_row.append(&action_btn);
                                        card_frame.append(&cert_row);
                                    }
                                }

                                detected_container.append(&card_frame);
                            }
                        }
                    }
                    UiEvent::EnrollFinished { result } => {
                        state.borrow_mut().busy = false;
                        scan_spinner.stop();
                        scan_spinner.set_visible(false);
                        confirm_enroll_btn.set_sensitive(true);
                        cancel_enroll_btn.set_sensitive(true);

                        match result {
                            Ok(msg) => {
                                enroll_status_lbl.set_visible(false);
                                stack.set_visible_child_name("main_page");

                                feedback_box.remove_css_class("status-card-warning");
                                feedback_box.add_css_class("status-card-active");
                                feedback_lbl.set_markup(&format!(
                                    "<b>✓ {}</b>",
                                    glib::markup_escape_text(&msg)
                                ));
                                feedback_box.set_visible(true);

                                trigger_scan();
                            }
                            Err(err) => {
                                enroll_status_lbl.set_markup(&format!(
                                    "<span foreground='#e01b24'><b>✗ {}</b></span>",
                                    glib::markup_escape_text(&err)
                                ));
                                enroll_status_lbl.set_visible(true);
                            }
                        }
                    }
                    UiEvent::RemoveFinished { result } => {
                        state.borrow_mut().busy = false;
                        scan_spinner.stop();
                        scan_spinner.set_visible(false);

                        match result {
                            Ok(msg) => {
                                feedback_box.remove_css_class("status-card-warning");
                                feedback_box.add_css_class("status-card-active");
                                feedback_lbl.set_markup(&format!(
                                    "<b>✓ {}</b>",
                                    glib::markup_escape_text(&msg)
                                ));
                                feedback_box.set_visible(true);
                            }
                            Err(err) => {
                                feedback_box.remove_css_class("status-card-active");
                                feedback_box.add_css_class("status-card-warning");
                                feedback_lbl.set_markup(&format!(
                                    "<b>⚠ {}</b>",
                                    glib::markup_escape_text(&err)
                                ));
                                feedback_box.set_visible(true);
                            }
                        }
                        trigger_scan();
                    }
        });

        UI_EVENT_HANDLER.with(|cell| {
            *cell.borrow_mut() = Some(handler);
        });
    }

    // Trigger initial scan on startup
    trigger_scan();

    window.present();
}

fn clear_box(b: &GtkBox) {
    while let Some(child) = b.first_child() {
        b.remove(&child);
    }
}

fn load_css_and_icons() {
    let provider = CssProvider::new();
    provider.load_from_data(APP_CSS);
    if let Some(display) = Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

/// Passively monitors PC/SC reader & card insertion/removal events in a background thread
fn start_pcsc_hotplug_monitor(stop_flag: Arc<AtomicBool>) {
    thread::spawn(move || {
        use pcsc::{Context, ReaderState, Scope, State};
        use std::ffi::CString;

        let Ok(pnp_name) = CString::new("\\\\?PnP?\\Notification") else {
            return;
        };

        let mut last_snapshot: Option<Vec<(String, bool)>> = None;

        while !stop_flag.load(Ordering::SeqCst) {
            let Ok(ctx) = Context::establish(Scope::User) else {
                thread::sleep(Duration::from_secs(3));
                continue;
            };

            let mut readers_buf = vec![0u8; 2048];
            let mut reader_states: Vec<ReaderState> = Vec::new();

            while !stop_flag.load(Ordering::SeqCst) {
                let names: Vec<CString> = match ctx.list_readers(&mut readers_buf) {
                    Ok(iter) => iter.map(|s| s.to_owned()).collect(),
                    Err(pcsc::Error::NoReadersAvailable) => Vec::new(),
                    Err(_) => break,
                };

                reader_states.clear();
                reader_states.push(ReaderState::new(pnp_name.clone(), State::UNAWARE));
                for name in &names {
                    reader_states.push(ReaderState::new(name.clone(), State::UNAWARE));
                }

                match ctx.get_status_change(Duration::from_millis(50), &mut reader_states) {
                    Ok(()) | Err(pcsc::Error::Timeout) => {}
                    Err(_) => break,
                }

                let mut current_snapshot: Vec<(String, bool)> = Vec::new();
                for rs in &mut reader_states {
                    rs.sync_current_state();
                    let name_str = rs.name().to_string_lossy().to_string();
                    if name_str != "\\\\?PnP?\\Notification" {
                        let is_present = rs.event_state().contains(State::PRESENT);
                        current_snapshot.push((name_str, is_present));
                    }
                }

                if let Some(prev) = &last_snapshot {
                    if prev != &current_snapshot {
                        last_snapshot = Some(current_snapshot);
                        thread::sleep(Duration::from_millis(700));
                        if !stop_flag.load(Ordering::SeqCst) {
                            dispatch_ui_event(UiEvent::PcscStateChanged);
                        }
                    }
                } else {
                    last_snapshot = Some(current_snapshot);
                }

                match ctx.get_status_change(Duration::from_secs(3600), &mut reader_states) {
                    Ok(()) => {
                        thread::sleep(Duration::from_millis(150));
                    }
                    Err(pcsc::Error::Timeout) => continue,
                    Err(_) => break,
                }
            }

            if !stop_flag.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_secs(2));
            }
        }
    });
}
