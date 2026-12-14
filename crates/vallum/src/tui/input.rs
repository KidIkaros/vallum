// SPDX-License-Identifier: Apache-2.0

//! Key handling: modes first, then the dashboard.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use super::actions;
use super::app::{App, Confirm, ConfirmAction, Form, PaletteState, View};
use super::keymap::{self, Action};

pub fn handle_mouse(app: &mut App, mouse: MouseEvent) {
    let size = crossterm::terminal::size().unwrap_or((120, 32));
    handle_mouse_at(app, mouse, size);
}

pub fn handle_mouse_at(app: &mut App, mouse: MouseEvent, (width, height): (u16, u16)) {
    // Command palette: rows are clickable; a click outside closes it.
    if app.palette.is_some() {
        handle_palette_mouse(app, mouse, (width, height));
        return;
    }
    match mouse.kind {
        MouseEventKind::ScrollDown => match scroll_field_mut(app) {
            Some(scroll) => *scroll = scroll.saturating_add(3),
            None => app.next_peer(),
        },
        MouseEventKind::ScrollUp => match scroll_field_mut(app) {
            Some(scroll) => *scroll = scroll.saturating_sub(3),
            None => app.previous_peer(),
        },
        MouseEventKind::Down(MouseButton::Left)
            if app.view == View::Dashboard
                && app.form.is_none()
                && app.confirm.is_none()
                && app.qr.is_none() =>
        {
            if mouse.row == 1 && !app.interfaces.is_empty() {
                match tab_strip_hit(app, mouse.column) {
                    Some(TabStripHit::Badge) | Some(TabStripHit::TogglePill) => {
                        dispatch(app, Action::ToggleService);
                        return;
                    }
                    Some(TabStripHit::Tab(index)) => {
                        app.selected = index;
                        app.peer_selected = 0;
                        return;
                    }
                    None => {}
                }
            }
            if !app.filtering && height >= 4 {
                if mouse.row == height - 2 {
                    handle_footer_nav_click(app, mouse.column);
                    return;
                }
                if mouse.row == height - 1 && app.toast.is_none() {
                    handle_footer_action_click(app, mouse.column, width);
                    return;
                }
            }
            if mouse.row >= 8 && mouse.row < height.saturating_sub(2) {
                let clicked_row = (mouse.row - 8) as usize;
                let filtered_count = app.filtered_peers().len();
                if clicked_row < filtered_count {
                    app.peer_selected = clicked_row;
                }
            }
        }
        _ => {}
    }
}

/// The palette open, a mouse event arrived: a left click on a visible row
/// runs that command, a left click anywhere else dismisses the palette, and
/// anything else (scroll, drag) is ignored with the palette kept open.
fn handle_palette_mouse(app: &mut App, mouse: MouseEvent, (width, height): (u16, u16)) {
    let Some(palette) = app.palette.take() else {
        return;
    };
    if let MouseEventKind::Down(MouseButton::Left) = mouse.kind {
        let popup = super::ui::palette_rect(Rect::new(0, 0, width, height));
        let first_row = popup.y + 2; // border + input line
        let max_rows = popup.height.saturating_sub(4) as usize;
        let commands = keymap::matching_commands(&palette.input);
        if mouse.row >= first_row
            && (mouse.row - first_row) < commands.len().min(max_rows) as u16
            && mouse.column > popup.x
            && mouse.column < popup.x + popup.width - 1
        {
            let index = keymap::window_start(commands.len(), palette.selected, max_rows)
                + (mouse.row - first_row) as usize;
            if let Some(command) = commands.get(index) {
                dispatch(app, command.action);
            }
        }
        // Left-click outside a row dismisses (palette already taken).
    } else {
        // Scroll/drag inside the palette: keep it open.
        app.palette = Some(palette);
    }
}

/// What a click on the tab-strip row hit, in columns. Pure hit-testing,
/// split from the mutations it triggers so the geometry can be read — and
/// one day tested — without a mouse event in hand.
enum TabStripHit {
    /// The service-state badge at the strip's left edge.
    Badge,
    /// An interface tab, by position in the interface list.
    Tab(usize),
    /// The trailing toggle pill after the tabs.
    TogglePill,
}

fn tab_strip_hit(app: &App, column: u16) -> Option<TabStripHit> {
    let badge_len = app
        .current()
        .map_or(11u16, |iface| match iface.service_state {
            Some(super::app::ServiceState::Active) => 10,
            Some(super::app::ServiceState::Failed) => 10,
            Some(super::app::ServiceState::Inactive) => 12,
            Some(super::app::ServiceState::Activating) => 12,
            Some(super::app::ServiceState::Deactivating) => 12,
            None => 11,
        });
    if column >= 1 && column < 1 + badge_len {
        return Some(TabStripHit::Badge);
    }
    let mut col_accum = 1 + badge_len + 1;
    for (idx, iface) in app.interfaces.iter().enumerate() {
        let tab_width = format!(" [{}/{}] {} ", idx + 1, app.interfaces.len(), iface.name)
            .chars()
            .count() as u16;
        if column >= col_accum && column < col_accum + tab_width {
            return Some(TabStripHit::Tab(idx));
        }
        col_accum += tab_width;
    }
    let toggle_start = col_accum + 1;
    if column >= toggle_start && column < toggle_start + 15 {
        return Some(TabStripHit::TogglePill);
    }
    None
}

fn handle_footer_nav_click(app: &mut App, column: u16) {
    // " : commands " pill (12 cols) + "  " (2 cols)
    if column < 12 {
        dispatch(app, Action::CommandPalette);
        return;
    }
    let mut col = 14u16;
    let items: &[(&str, &str, Option<Action>)] = &[
        ("Tab", "iface", Some(Action::NextInterface)),
        ("↑/↓", "peer", Some(Action::NextPeer)),
        ("/", "filter", Some(Action::Filter)),
        ("o", "sort", Some(Action::Sort)),
        ("│", "", None),
        ("?", "help", Some(Action::Help)),
        ("q", "quit", Some(Action::Quit)),
    ];
    for &(key, label, action) in items {
        let span_width = if label.is_empty() {
            key.chars().count() as u16 + 2
        } else {
            key.chars().count() as u16 + 1 + label.chars().count() as u16 + 2
        };
        if column >= col && column < col + span_width.saturating_sub(2) {
            if let Some(act) = action {
                dispatch(app, act);
            }
            return;
        }
        col += span_width;
    }
}

fn handle_footer_action_click(app: &mut App, column: u16, width: u16) {
    let compact: &[(&str, &str, Option<Action>)] = &[
        ("Space", "toggle", Some(Action::ToggleService)),
        ("a", "add", Some(Action::AddPeer)),
        ("e", "edit", Some(Action::EditPeer)),
        ("d", "rm", Some(Action::RemovePeer)),
        ("i", "import", Some(Action::ImportBundle)),
        ("b", "bundle", Some(Action::ExportBundle)),
        ("y", "copy", Some(Action::YankPublicLine)),
    ];
    let wide: &[(&str, &str, Option<Action>)] = &[
        ("Space", "toggle", Some(Action::ToggleService)),
        ("a", "add", Some(Action::AddPeer)),
        ("e", "edit", Some(Action::EditPeer)),
        ("d", "remove", Some(Action::RemovePeer)),
        ("b", "bundle", Some(Action::ExportBundle)),
        ("i", "import", Some(Action::ImportBundle)),
        ("p", "ping", Some(Action::Ping)),
        ("y", "copy", Some(Action::YankPublicLine)),
        ("│", "", None),
        ("C", "config", Some(Action::InterfaceForm)),
        ("E", "edit", Some(Action::EditConfig)),
        ("W", "save", Some(Action::SaveRuntime)),
        ("l", "logs", Some(Action::Logs)),
        ("r", "refresh", Some(Action::Refresh)),
    ];
    let items = if width < 100 { compact } else { wide };
    let mut col = 0u16;
    for &(key, label, action) in items {
        let span_width = if label.is_empty() {
            key.chars().count() as u16 + 1
        } else {
            key.chars().count() as u16 + 1 + label.chars().count() as u16 + 2
        };
        if column >= col && column < col + span_width.saturating_sub(2) {
            if let Some(act) = action {
                dispatch(app, act);
            }
            return;
        }
        col += span_width;
    }
}

pub fn handle_paste(app: &mut App, text: String) {
    let clean = text.replace(['\r', '\n'], "");
    if clean.is_empty() {
        return;
    }
    if let Some(palette) = app.palette.as_mut() {
        palette.input.push_str(&clean);
        palette.selected = 0;
        return;
    }
    if let Some(mut form) = app.form.take() {
        let field = &mut form.fields[form.focus];
        if field.masked {
            field.value.push_str(&clean);
            form.cursor = field.value.chars().count();
        } else {
            let byte_index = field
                .value
                .char_indices()
                .nth(form.cursor)
                .map_or(field.value.len(), |(index, _)| index);
            field.value.insert_str(byte_index, &clean);
            form.cursor += clean.chars().count();
        }
        app.form = Some(form);
        return;
    }
    if app.filtering {
        app.peer_filter.push_str(&clean);
        app.peer_selected = 0;
    }
}

pub fn handle(app: &mut App, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit = true;
        return;
    }
    if app.qr.is_some() {
        handle_qr(app, key);
        return;
    }
    if app.filtering {
        handle_filter(app, key);
        return;
    }
    if app.form.is_some() {
        handle_form(app, key);
        return;
    }
    if app.confirm.is_some() {
        handle_confirm(app, key);
        return;
    }
    // The `:` command palette: type to filter, Enter runs the highlighted
    // command — every dashboard action without memorizing a binding.
    if app.palette.is_some() {
        handle_palette(app, key);
        return;
    }
    match app.view {
        View::Help => {
            handle_scroll_view(app, &key);
            return;
        }
        View::Logs => {
            match key.code {
                KeyCode::Char('r') => actions::load_logs(app),
                KeyCode::Char('f') => {
                    app.logs_follow = !app.logs_follow;
                    app.notify(if app.logs_follow {
                        "log follow on"
                    } else {
                        "log follow off"
                    });
                }
                _ => handle_scroll_view(app, &key),
            }
            return;
        }
        View::Account => {
            // Modal context, fixed keys by design (see keymap docs): `a` arms
            // and `p` panics only while the plan is open — nothing global.
            match key.code {
                KeyCode::Char('r') => actions::trial_plan(app),
                KeyCode::Char('a') => actions::trial_arm(app),
                KeyCode::Char('p') => actions::trial_revert(app),
                _ => handle_scroll_view(app, &key),
            }
            return;
        }
        View::Health => {
            match key.code {
                KeyCode::Char('r') | KeyCode::Char('H') => actions::health_check(app),
                _ => handle_scroll_view(app, &key),
            }
            return;
        }
        View::Diff => {
            match key.code {
                KeyCode::Enter => actions::apply_config(app),
                _ => handle_scroll_view(app, &key),
            }
            return;
        }
        View::Dashboard => {}
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        app.quit = true;
        return;
    }
    if let Some(action) = app.keymap.action_for(&key) {
        dispatch(app, action);
    }
}

/// The peer the selection points at, paired with its index in the unfiltered
/// device list — the pair every peer-editing action needs, since forms and
/// confirmations address peers by their original position, not the filtered
/// one.
fn selected_peer_with_index(app: &App) -> Option<(super::app::PeerView, usize)> {
    let peer = app.current_peer().cloned()?;
    let index = app
        .current_peer_original_index()
        .unwrap_or(app.peer_selected);
    Some((peer, index))
}

/// Run a dashboard action, whether it came from a key binding, the command
/// palette, or a mouse click on a palette row.
fn dispatch(app: &mut App, action: Action) {
    match action {
        Action::Quit => app.quit = true,
        Action::Help => {
            app.help_scroll = 0;
            app.view = View::Help;
        }
        Action::Refresh => {
            actions::refresh(app);
            if let Some(interface) = app.current() {
                if interface.error.is_some() {
                    app.notify("refresh failed: control unavailable");
                } else {
                    app.notify("refreshed · live");
                }
            } else {
                app.notify("refreshed");
            }
        }
        Action::AutoRefresh => {
            app.refresh_rate = if app.refresh_rate == 0 { 1000 } else { 0 };
            app.notify(if app.refresh_rate == 0 {
                "auto-refresh off · r refreshes"
            } else {
                "auto-refresh on (1s)"
            });
        }
        Action::CommandPalette => app.palette = Some(PaletteState::default()),
        Action::Filter => app.filtering = true,
        Action::ClearFilter => {
            if !app.peer_filter.is_empty() {
                app.peer_filter.clear();
                app.peer_selected = 0;
                app.notify("filter cleared");
            }
        }
        Action::Sort => app.cycle_sort(),
        Action::NextInterface => app.next_interface(),
        Action::PrevInterface => app.previous_interface(),
        Action::NextPeer => app.next_peer(),
        Action::PrevPeer => app.previous_peer(),
        Action::ScrollPeersDown => app.scroll_peers(5),
        Action::ScrollPeersUp => app.scroll_peers(-5),
        Action::FirstPeer => app.select_first_peer(),
        Action::LastPeer => app.select_last_peer(),
        Action::AddPeer => app.form = Some(Form::add_peer()),
        Action::InvitePeer => app.form = Some(Form::invite_peer()),
        Action::RotatePeer => {
            if let Some((peer, index)) = selected_peer_with_index(app) {
                app.form = Some(Form::rotate_peer(index, &peer));
            } else {
                app.notify("no peer selected");
            }
        }
        Action::FinalizePeer => {
            if let Some(peer) = app.current_peer().cloned() {
                if !peer.rotating {
                    app.notify(format!("{} has no open key rotation", peer.name));
                } else {
                    app.confirm = Some(Confirm {
                        action: ConfirmAction::FinalizePeer {
                            name: peer.name.clone(),
                        },
                        config: String::new(),
                    });
                }
            } else {
                app.notify("no peer selected");
            }
        }
        Action::EditPeer => {
            if let Some((peer, index)) = selected_peer_with_index(app) {
                app.form = Some(Form::edit_peer(index, &peer));
            } else {
                app.notify("no peer selected");
            }
        }
        Action::RemovePeer => {
            if let Some((peer, index)) = selected_peer_with_index(app) {
                let label = if !peer.name.is_empty() {
                    format!("peer '{}' ({})", peer.name, peer.allowed_ips.join(", "))
                } else {
                    format!(
                        "peer {} ({})",
                        peer.fingerprint,
                        peer.allowed_ips.join(", ")
                    )
                };
                app.confirm = Some(Confirm {
                    action: ConfirmAction::RemovePeer { index, label },
                    config: String::new(),
                });
            } else {
                app.notify("no peer selected");
            }
        }
        Action::Keygen => actions::keygen(app),
        Action::ExportBundle => actions::export_bundle(app),
        Action::EditConfig => actions::edit_config(app),
        Action::InterfaceForm => actions::interface_form(app),
        Action::RuntimeForm => {
            if let Some(device) = app.current_device().cloned() {
                app.form = Some(Form::device(&device));
            } else {
                app.notify("no device to configure");
            }
        }
        Action::ToggleService => actions::toggle_service(app),
        Action::Ping => actions::ping_peer(app),
        Action::ImportBundle => actions::import_bundle(app),
        Action::SetupServer => app.form = Some(Form::setup_server()),
        Action::SetupClient => app.form = Some(Form::join_network()),
        Action::CloseEnrollment => actions::close_enrollment(app),
        Action::SyncCheck => actions::check_updates(app),
        Action::SyncHost => actions::sync_host(app),
        Action::EnableUnits => actions::enable_units(app),
        Action::DisableUnits => actions::disable_units(app),
        Action::RestartService => actions::restart_service(app),
        Action::YankPublicLine => actions::yank_public_line(app),
        Action::YankAddress => actions::yank_peer_address(app),
        Action::SaveRuntime => actions::save_runtime_config(app),
        Action::Logs => actions::load_logs(app),
        Action::Health => actions::health_check(app),
        Action::TrialPlan => actions::trial_plan(app),
        Action::TrialRevert => actions::trial_revert(app),
        Action::AccountPanel => actions::account_panel(app),
    }
}

fn handle_qr(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => app.qr = None,
        KeyCode::Char('n') | KeyCode::Right => {
            if let Some(qr) = app.qr.as_mut() {
                qr.next();
            }
        }
        KeyCode::Char('p') | KeyCode::Left => {
            if let Some(qr) = app.qr.as_mut() {
                qr.previous();
            }
        }
        _ => {}
    }
}

fn handle_filter(app: &mut App, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('u') {
        app.peer_filter.clear();
        app.peer_selected = 0;
        return;
    }
    match key.code {
        KeyCode::Esc => {
            app.filtering = false;
            app.peer_filter.clear();
            app.peer_selected = 0;
        }
        KeyCode::Enter => {
            app.filtering = false;
        }
        KeyCode::Backspace => {
            app.peer_filter.pop();
            app.peer_selected = 0;
        }
        KeyCode::Char(c) => {
            app.peer_filter.push(c);
            app.peer_selected = 0;
        }
        _ => {}
    }
}

fn handle_confirm(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Enter => actions::confirm(app),
        KeyCode::Esc => app.confirm = None,
        _ => {}
    }
}

fn handle_palette(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => app.palette = None,
        KeyCode::Enter => {
            if let Some(palette) = app.palette.take() {
                let commands = keymap::matching_commands(&palette.input);
                if let Some(command) = commands.get(palette.selected) {
                    dispatch(app, command.action);
                }
            }
        }
        KeyCode::Backspace => {
            if let Some(palette) = app.palette.as_mut() {
                palette.input.pop();
                palette.selected = 0;
            }
        }
        KeyCode::Down => {
            if let Some(palette) = app.palette.as_mut() {
                let last = keymap::matching_commands(&palette.input)
                    .len()
                    .saturating_sub(1);
                palette.selected = (palette.selected + 1).min(last);
            }
        }
        KeyCode::Up => {
            if let Some(palette) = app.palette.as_mut() {
                palette.selected = palette.selected.saturating_sub(1);
            }
        }
        KeyCode::PageDown => {
            if let Some(palette) = app.palette.as_mut() {
                let last = keymap::matching_commands(&palette.input)
                    .len()
                    .saturating_sub(1);
                palette.selected = (palette.selected + 8).min(last);
            }
        }
        KeyCode::PageUp => {
            if let Some(palette) = app.palette.as_mut() {
                palette.selected = palette.selected.saturating_sub(8);
            }
        }
        KeyCode::Home => {
            if let Some(palette) = app.palette.as_mut() {
                palette.selected = 0;
            }
        }
        KeyCode::End => {
            if let Some(palette) = app.palette.as_mut() {
                palette.selected = keymap::matching_commands(&palette.input)
                    .len()
                    .saturating_sub(1);
            }
        }
        KeyCode::Char(character) => {
            if let Some(palette) = app.palette.as_mut() {
                palette.input.push(character);
                palette.selected = 0;
            }
        }
        _ => {}
    }
}

/// Project the active view's scroll field, if it has one. The dashboard
/// selects peers instead of scrolling, so it projects nothing — the mouse
/// wheel relies on that distinction.
fn scroll_field_mut(app: &mut App) -> Option<&mut usize> {
    match app.view {
        View::Help => Some(&mut app.help_scroll),
        View::Logs => Some(&mut app.logs_scroll),
        View::Account => Some(&mut app.trial_scroll),
        View::Health => Some(&mut app.health_scroll),
        View::Diff => Some(&mut app.diff_scroll),
        View::Dashboard => None,
    }
}

/// The end-of-view target each scrolling view pins `End`/`G` to: the content
/// length minus a page, except Help, whose end is a fixed constant because
/// its content is static.
fn scroll_end(app: &App) -> usize {
    match app.view {
        View::Help => 100,
        View::Logs => app.logs.len().saturating_sub(10),
        View::Account => app.trial_lines.len().saturating_sub(10),
        View::Health => app.health_lines.len().saturating_sub(10),
        View::Diff => app
            .diff
            .as_ref()
            .map_or(0, |d| d.rows.len().saturating_sub(10)),
        View::Dashboard => 0,
    }
}

/// The skeleton every scrolling view shares: `Esc`/`q` return to the
/// dashboard and reset the scroll (`?` too, in Help, whose content invites
/// pressing it again); line, page, home and end keys move the scroll. The
/// per-view differences are data — the page step and the end target — so
/// they live in `scroll_end` and the step literal here, not in five copies
/// of the same match.
fn handle_scroll_view(app: &mut App, key: &KeyEvent) {
    let page = if app.view == View::Help { 8 } else { 10 };
    let end = scroll_end(app);
    let exits = matches!(key.code, KeyCode::Esc | KeyCode::Char('q'))
        || (app.view == View::Help && key.code == KeyCode::Char('?'));
    if exits {
        // Reset the scroll before leaving: the projection keys off the view,
        // so once the view flips to the dashboard there is no field to reset.
        if let Some(scroll) = scroll_field_mut(app) {
            *scroll = 0;
        }
        app.view = View::Dashboard;
        return;
    }
    let Some(scroll) = scroll_field_mut(app) else {
        return;
    };
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => *scroll = scroll.saturating_add(1),
        KeyCode::Char('k') | KeyCode::Up => *scroll = scroll.saturating_sub(1),
        KeyCode::PageDown => *scroll = scroll.saturating_add(page),
        KeyCode::PageUp => *scroll = scroll.saturating_sub(page),
        KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
        KeyCode::End | KeyCode::Char('G') => *scroll = end,
        _ => {}
    }
}

fn handle_form(app: &mut App, key: KeyEvent) {
    let Some(mut form) = app.form.clone() else {
        return;
    };
    match key.code {
        KeyCode::Esc => {
            app.form = None;
            return;
        }
        KeyCode::Tab | KeyCode::Down => {
            form.focus = (form.focus + 1) % form.fields.len();
            form.cursor = form.fields[form.focus].value.chars().count();
        }
        KeyCode::BackTab | KeyCode::Up => {
            form.focus = (form.focus + form.fields.len() - 1) % form.fields.len();
            form.cursor = form.fields[form.focus].value.chars().count();
        }
        KeyCode::Enter => {
            app.form = Some(form);
            actions::submit_form(app);
            return;
        }
        KeyCode::Backspace => {
            let field = &mut form.fields[form.focus];
            if field.masked {
                field.value.pop();
                form.cursor = field.value.chars().count();
            } else if form.cursor > 0 {
                if let Some((byte_index, _)) = field.value.char_indices().nth(form.cursor - 1) {
                    field.value.remove(byte_index);
                    form.cursor -= 1;
                }
            }
        }
        KeyCode::Delete => {
            let field = &mut form.fields[form.focus];
            if !field.masked {
                if let Some((byte_index, _)) = field.value.char_indices().nth(form.cursor) {
                    field.value.remove(byte_index);
                }
            }
        }
        KeyCode::Left => {
            if !form.fields[form.focus].masked {
                form.cursor = form.cursor.saturating_sub(1);
            }
        }
        KeyCode::Right => {
            if !form.fields[form.focus].masked {
                form.cursor = (form.cursor + 1).min(form.fields[form.focus].value.chars().count());
            }
        }
        KeyCode::Home => {
            if !form.fields[form.focus].masked {
                form.cursor = 0;
            }
        }
        KeyCode::End => {
            form.cursor = form.fields[form.focus].value.chars().count();
        }
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            form.fields[form.focus].value.clear();
            form.cursor = 0;
        }
        KeyCode::Char(character) => {
            let field = &mut form.fields[form.focus];
            let byte_index = if field.masked {
                field.value.len()
            } else {
                field
                    .value
                    .char_indices()
                    .nth(form.cursor)
                    .map_or(field.value.len(), |(index, _)| index)
            };
            field.value.insert(byte_index, character);
            form.cursor += 1;
        }
        _ => {}
    }
    app.form = Some(form);
}
