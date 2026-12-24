//! Asks the person, in a window of the system that the page can neither fill in nor press.

use makowire::store::Result;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

/// True only if the person pressed the button `yes`. Closing the window means no.
pub fn ask(handle: &AppHandle, title: &str, text: &str, yes: &str) -> Result<bool> {
    let begun = Instant::now();
    let agreed = show(handle, title, text, yes)?;
    // Such as when a key is still held down from pressing the button in the page.
    if agreed && begun.elapsed() < Duration::from_millis(500) {
        return Err("That was answered before it could be read, so nothing was done.".into());
    }
    Ok(agreed)
}

/// Not with the dialog library: there, a stray Enter means yes, because `yes` comes first.
#[cfg(windows)]
fn show(handle: &AppHandle, title: &str, text: &str, yes: &str) -> Result<bool> {
    use windows_sys::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_WARNING_ICON,
        TDF_ALLOW_DIALOG_CANCELLATION, TDF_POSITION_RELATIVE_TO_WINDOW, TDF_SIZE_TO_CONTENT,
        TaskDialogIndirect,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::IDCANCEL;
    const YES: i32 = 1000;

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    let (name, title, text) = (wide("Makowire"), wide(title), wide(text));
    let (yes, no) = (wide(yes), wide("Cancel"));
    let button = |id, text: &[u16]| TASKDIALOG_BUTTON {
        nButtonID: id,
        pszButtonText: text.as_ptr(),
    };
    let buttons = [button(YES, &yes), button(IDCANCEL, &no)];
    let window = handle
        .get_webview_window("main")
        .ok_or("the window is gone")?;
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window.hwnd()?.0,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
            | TDF_POSITION_RELATIVE_TO_WINDOW
            | TDF_SIZE_TO_CONTENT,
        pszWindowTitle: name.as_ptr(),
        Anonymous1: TASKDIALOGCONFIG_0 {
            pszMainIcon: TD_WARNING_ICON,
        },
        pszMainInstruction: title.as_ptr(),
        pszContent: text.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDCANCEL,
        // SAFETY: plain numbers and pointers, for which zero is valid and means "not used".
        ..unsafe { std::mem::zeroed() }
    };
    let mut pressed = 0;
    // SAFETY: `config` states its size, and all it points to lives until this returns.
    let result = unsafe {
        TaskDialogIndirect(
            &config,
            &mut pressed,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result != 0 {
        return Err(format!("Windows couldn't show the question (error {result:#x})").into());
    }
    Ok(pressed == YES)
}

/// The dialog library preselects `yes` here, where a stray Enter is enough. So this makes its own.
#[cfg(target_os = "linux")]
fn show(handle: &AppHandle, title: &str, text: &str, yes: &str) -> Result<bool> {
    use gtk::prelude::*;
    use gtk::{ButtonsType, DialogFlags, MessageDialog, MessageType, ResponseType};

    let window = handle
        .get_webview_window("main")
        .ok_or("the window is gone")?;
    let (title, text, yes) = (title.to_owned(), text.to_owned(), yes.to_owned());
    let (send, answer) = std::sync::mpsc::channel();
    // GTK can only be used from the thread of the window.
    handle.run_on_main_thread(move || {
        let Ok(parent) = window.gtk_window() else {
            return;
        };
        let question = MessageDialog::new(
            Some(&parent),
            DialogFlags::MODAL | DialogFlags::DESTROY_WITH_PARENT,
            MessageType::Warning,
            ButtonsType::None,
            &title,
        );
        question.set_title("Makowire");
        question.set_secondary_text(Some(&text));
        question.add_button(&yes, ResponseType::Accept);
        let cancel = question.add_button("Cancel", ResponseType::Cancel);
        question.set_default_response(ResponseType::Cancel);
        question.connect_response(move |question, pressed| {
            let _ = send.send(pressed == ResponseType::Accept);
            question.close();
        });
        question.show_all();
        cancel.grab_focus();
    })?;
    // Without an answer, such as when the window closed, it is a no.
    Ok(answer.recv().unwrap_or(false))
}

/// macOS gives the first button to Enter, so that one is Cancel here. Not with Tauri's plugin:
/// it takes a question that broke off for the second button, which would be `yes`.
#[cfg(not(any(windows, target_os = "linux")))]
fn show(handle: &AppHandle, title: &str, text: &str, yes: &str) -> Result<bool> {
    use rfd::{AsyncMessageDialog, MessageButtons, MessageDialogResult, MessageLevel};

    let window = handle
        .get_webview_window("main")
        .ok_or("the window is gone")?;
    let (title, text, button) = (title.to_owned(), text.to_owned(), yes.to_owned());
    let (send, answer) = std::sync::mpsc::channel();
    // Windows can only be made from the main thread, which must not wait for the answer.
    handle.run_on_main_thread(move || {
        let pressed = AsyncMessageDialog::new()
            .set_level(MessageLevel::Warning)
            .set_title(title)
            .set_description(text)
            .set_buttons(MessageButtons::OkCancelCustom("Cancel".into(), button))
            .set_parent(&window)
            .show();
        std::thread::spawn(move || send.send(tauri::async_runtime::block_on(pressed)));
    })?;
    Ok(matches!(answer.recv(), Ok(MessageDialogResult::Custom(pressed)) if pressed == yes))
}
