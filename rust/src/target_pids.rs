use std::collections::HashSet;

use crate::processes::ProcessInfo;

/// Отслеживает набор PID процессов, имя которых соответствует целевому
/// EXE без учёта регистра. Не запускает перечисление процессов сам:
/// список процессов передаётся в `update`
pub struct TargetPidTracker {
    exe: String,
    pids: HashSet<u32>,
}

impl TargetPidTracker {
    /// Создаёт трекер для целевого EXE; начальный набор PID пуст
    pub fn new(exe: &str) -> Self {
        Self {
            exe: exe.to_string(),
            pids: HashSet::new(),
        }
    }

    /// Обновляет набор PID по переданному списку процессов: выбирает PID
    /// с именем EXE без учёта регистра, исключает PID=0 и дубликаты.
    /// Возвращает отсортированные списки добавленных и удалённых PID
    pub fn update(&mut self, processes: &[ProcessInfo]) -> (Vec<u32>, Vec<u32>) {
        let mut next: HashSet<u32> = HashSet::new();
        for process in processes {
            if process.pid == 0 {
                continue;
            }
            if process.name.eq_ignore_ascii_case(&self.exe) {
                next.insert(process.pid);
            }
        }

        let mut added: Vec<u32> = next.difference(&self.pids).copied().collect();
        let mut removed: Vec<u32> = self.pids.difference(&next).copied().collect();
        added.sort_unstable();
        removed.sort_unstable();

        self.pids = next;

        (added, removed)
    }

    /// Возвращает текущий набор PID
    pub fn pids(&self) -> &HashSet<u32> {
        &self.pids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
        }
    }

    #[test]
    fn target_pids_selected_case_insensitive_without_duplicates() {
        let mut tracker = TargetPidTracker::new("game.exe");

        let processes = [
            process(10, "Game.exe"),
            process(11, "game.EXE"),
            process(12, "game.exe"),
            process(13, "other.exe"),
            process(10, "GAME.EXE"),
            process(0, "game.exe"),
            process(14, "game.exe.bak"),
        ];

        let (added, removed) = tracker.update(&processes);

        assert_eq!(added, vec![10, 11, 12]);
        assert!(removed.is_empty());
        assert_eq!(*tracker.pids(), HashSet::from([10, 11, 12]));
    }

    #[test]
    fn update_with_unchanged_list_returns_empty_diffs() {
        let mut tracker = TargetPidTracker::new("game.exe");

        let processes = [process(10, "game.exe"), process(11, "Game.exe")];

        let (added_first, _) = tracker.update(&processes);
        let (added, removed) = tracker.update(&processes);

        assert_eq!(added_first, vec![10, 11]);
        assert!(added.is_empty());
        assert!(removed.is_empty());
        assert_eq!(*tracker.pids(), HashSet::from([10, 11]));
    }

    #[test]
    fn update_adds_and_removes_processes() {
        let mut tracker = TargetPidTracker::new("game.exe");

        let first = [process(10, "game.exe"), process(11, "game.exe")];
        tracker.update(&first);

        let second = [process(11, "game.exe"), process(12, "game.exe")];
        let (added, removed) = tracker.update(&second);

        assert_eq!(added, vec![12]);
        assert_eq!(removed, vec![10]);
        assert_eq!(*tracker.pids(), HashSet::from([11, 12]));

        let empty = tracker.update(&[]);
        assert!(empty.0.is_empty());
        assert_eq!(empty.1, vec![11, 12]);
        assert!(tracker.pids().is_empty());
    }
}
