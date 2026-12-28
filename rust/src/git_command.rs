use std::process::Command;

/// Возвращает Command для запуска git. На Windows скрывает всплывающее
/// консольное окно (CREATE_NO_WINDOW), чтобы операции git не показывали окно.
pub(crate) fn git_command() -> Command {
    let command = Command::new("git");

    #[cfg(windows)]
    let command = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = command;
        command.creation_flags(CREATE_NO_WINDOW);
        command
    };

    command
}
