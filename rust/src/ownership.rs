use crate::network::{EtwEvent, EtwEventKind, FlowKey, Protocol};
use std::collections::HashMap;

/// Время жизни владельца потока в микросекундах (120 секунд)
const FLOW_OWNER_TTL_US: u64 = 120_000_000;
const MAX_FLOW_OWNERS: usize = 16_384;

/// Таблица владельцев сетевых соединений
pub struct FlowOwners {
    /// Карта ключ потока -> (владелец PID, последняя временная метка записи)
    owners: HashMap<FlowKey, (u32, u64)>,
}

impl FlowOwners {
    /// Создание пустой таблицы владельцев
    pub fn new() -> Self {
        Self {
            owners: HashMap::new(),
        }
    }

    /// Обработка события ETW
    pub fn observe(&mut self, event: &EtwEvent) {
        if event.pid == 0 {
            return;
        }

        if event.kind == EtwEventKind::Connect && event.flow_key.protocol != Protocol::Tcp {
            return;
        }

        let key = &event.flow_key;
        let timestamp = event.capture_time_us;

        if let Some((pid, last_ts)) = self.owners.get_mut(key) {
            if timestamp < *last_ts {
                return;
            }

            match event.kind {
                EtwEventKind::Disconnect if *pid == event.pid => {
                    *pid = 0;
                    *last_ts = timestamp;
                }
                EtwEventKind::Disconnect => {}
                EtwEventKind::Connect if timestamp > *last_ts => {
                    *pid = event.pid;
                    *last_ts = timestamp;
                }
                EtwEventKind::Connect | EtwEventKind::Send | EtwEventKind::Receive => {
                    if *pid != event.pid {
                        *pid = 0;
                    }
                    *last_ts = timestamp;
                }
            }
        } else if event.kind != EtwEventKind::Disconnect && self.owners.len() < MAX_FLOW_OWNERS {
            self.owners.insert(*key, (event.pid, timestamp));
        }
    }

    /// Получение PID владельца по ключу потока
    #[cfg(test)]
    pub fn owner(&self, key: &FlowKey) -> Option<u32> {
        // Если есть запись с PID=0 — значит владелец неизвестен/сброшен, возвращаем None
        self.owners
            .get(key)
            .and_then(|(pid, _ts)| if *pid != 0 { Some(*pid) } else { None })
    }

    /// Получение PID владельца по ключу потока и времени захвата пакета
    /// Возвращает Some(PID), только если:
    /// 1. Ключ существует в HashMap
    /// 2. PID не равен 0
    /// 3. capture_time_us не меньше timestamp записи
    /// 4. Возраст записи (capture_time_us - timestamp) меньше FLOW_OWNER_TTL_US
    pub fn owner_at(&self, key: &FlowKey, capture_time_us: u64) -> Option<u32> {
        let &(pid, timestamp) = self.owners.get(key)?;
        let age = capture_time_us.checked_sub(timestamp)?;
        (pid != 0 && age < FLOW_OWNER_TTL_US).then_some(pid)
    }

    /// Удаление всех записей указанного владельца PID
    /// Возвращает количество удалённых записей.
    /// PID=0 не удаляет записи, записи остальных владельцев сохраняются.
    pub fn remove_pid(&mut self, pid: u32) -> usize {
        if pid == 0 {
            return 0;
        }

        let before = self.owners.len();
        self.owners
            .retain(|_key, (owner_pid, _ts)| *owner_pid != pid);
        before.saturating_sub(self.owners.len())
    }

    /// Удаление записей старше FLOW_OWNER_TTL_US
    /// Возвращает количество удалённых записей
    pub fn prune_expired(&mut self, now_us: u64) -> usize {
        let ttl = FLOW_OWNER_TTL_US;
        let before = self.owners.len();

        // Удаляем устаревшие записи независимо от PID, включая PID=0
        // Записи с timestamp == now_us - TTL удаляются (равно или больше)
        self.owners.retain(|_key, (_pid, ts)| {
            let age = now_us.saturating_sub(*ts);
            age < ttl
        });

        let after = self.owners.len();
        before.saturating_sub(after)
    }
}

#[cfg(test)]
mod tests;
