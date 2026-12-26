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
    #[cfg(test)]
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
mod tests {
    use super::*;

    #[test]
    fn test_owner_at_valid() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        let connect_event = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&connect_event);

        // Запрос в момент записи должен вернуть Some(1111)
        assert_eq!(owners.owner_at(&key, 1_000_000), Some(1111));

        // Запрос в пределах TTL (120_000_000 мкс) должен вернуть Some(1111)
        assert_eq!(owners.owner_at(&key, 120_999_999), Some(1111));
    }

    #[test]
    fn test_owner_at_before_observation() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        let connect_event = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&connect_event);

        // Запрос до записи (capture_time_us < timestamp) должен вернуть None
        assert_eq!(owners.owner_at(&key, 999_999), None);
    }

    #[test]
    fn test_owner_at_expired() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        let connect_event = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&connect_event);

        // Запрос после TTL должен вернуть None
        assert_eq!(owners.owner_at(&key, 121_000_000), None);
    }

    #[test]
    fn test_owner_at_unknown() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Сначала ключ отсутствует
        assert_eq!(owners.owner_at(&key, 1_000_000), None);

        let connect_event = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&connect_event);

        let disconnect_event = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        };

        owners.observe(&disconnect_event);

        // После Disconnect с тем же PID запись существует, но PID=0
        assert_eq!(owners.owner_at(&key, 2_000_000), None);
    }

    #[test]
    fn test_register_owner() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };
        let event = EtwEvent {
            flow_key: key,
            pid: 1234,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&event);
        assert_eq!(owners.owner(&key), Some(1234));
    }

    #[test]
    fn test_different_flow_keys() {
        let mut owners = FlowOwners::new();
        let key1 = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };
        let key2 = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 35),
            remote_port: 443,
        };

        let event1 = EtwEvent {
            flow_key: key1,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        let event2 = EtwEvent {
            flow_key: key2,
            pid: 2222,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&event1);
        owners.observe(&event2);

        assert_eq!(owners.owner(&key1), Some(1111));
        assert_eq!(owners.owner(&key2), Some(2222));
    }

    #[test]
    fn test_stale_event() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Сначала добавляем новое событие (устанавливаем метку)
        let event_new = EtwEvent {
            flow_key: key,
            pid: 9999,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000, // Новая метка
        };

        owners.observe(&event_new);
        assert_eq!(owners.owner(&key), Some(9999));

        // Затем пробуем добавить старое событие — должно быть проигнорировано
        let event_old = EtwEvent {
            flow_key: key,
            pid: 1234,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 500_000, // Старая метка (< текущей)
        };

        owners.observe(&event_old);
        assert_eq!(owners.owner(&key), Some(9999)); // Стало не должно измениться
    }

    #[test]
    fn test_disconnect() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        let connect_event = EtwEvent {
            flow_key: key,
            pid: 1234,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&connect_event);
        assert_eq!(owners.owner(&key), Some(1234));

        // Disconnect с тем же PID сбрасывает владельца и обновляет timestamp
        let disconnect_event = EtwEvent {
            flow_key: key,
            pid: 1234, // Тот же PID что был у владельца
            kind: EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        };

        owners.observe(&disconnect_event);
        assert_eq!(owners.owner(&key), None);
    }

    #[test]
    fn test_pid_conflict() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Первый Connect с PID=1111
        let event1 = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        owners.observe(&event1);
        assert_eq!(owners.owner(&key), Some(1111));

        // Второй Connect с другим PID на том же FlowKey и той же метке — конфликт
        let event2 = EtwEvent {
            flow_key: key,
            pid: 2222,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000, // Та же метка — конфликт
        };

        owners.observe(&event2);
        // При конфликте двух PID устанавливаем None (PID=0)
        assert_eq!(owners.owner(&key), None);
    }

    #[test]
    fn test_tcp_connect_new_owner() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Первый Connect устанавливает владельца
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 1000,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        });

        assert_eq!(owners.owner(&key), Some(1000));

        // TCP Connect с более поздней меткой назначает нового владельца (перезаписывает)
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 2000,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 3_000_000, // Позже первого Connect
        });

        assert_eq!(owners.owner(&key), Some(2000));
    }

    #[test]
    fn test_disconnect_different_pid() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Устанавливаем владельца с PID=1111
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        });

        assert_eq!(owners.owner(&key), Some(1111));

        // Disconnect от чужого PID (PID=9999) не должен сбрасывать владельца
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 9999,
            kind: EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        });

        assert_eq!(owners.owner(&key), Some(1111)); // Владелец остаётся
    }

    #[test]
    fn test_stale_disconnect() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 2_000_000));

        owners.observe(&event(key, 1111, EtwEventKind::Disconnect, 1_000_000));

        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_events_with_pid_zero() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // События с PID=0 игнорируются независимо от типа события
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 0,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        });

        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 0,
            kind: EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        });

        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 0,
            kind: EtwEventKind::Send,
            size: 64,
            capture_time_us: 3_000_000,
        });

        // Владелец так и не был установлен (или был установлен ранее другим событием)
        assert_eq!(owners.owner(&key), None);
    }

    #[test]
    fn test_stale_send_after_disconnect() {
        let mut owners = FlowOwners::new();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        // Устанавливаем владельца с PID=1111
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        });

        assert_eq!(owners.owner(&key), Some(1111));

        // Disconnect с тем же PID сбрасывает владельца
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        });

        assert_eq!(owners.owner(&key), None);

        // Старый Send (с меткой < текущего Disconnect) должен быть игнорирован
        owners.observe(&EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: EtwEventKind::Send,
            size: 64,
            capture_time_us: 1_500_000, // Между Connect и Disconnect
        });

        assert_eq!(owners.owner(&key), None); // Владелец всё ещё отсутствует
    }

    fn sample_key(protocol: Protocol) -> FlowKey {
        FlowKey {
            protocol,
            local_ip: std::net::Ipv4Addr::new(192, 168, 10, 185),
            local_port: 51000,
            remote_ip: std::net::Ipv4Addr::new(203, 0, 113, 1),
            remote_port: 443,
        }
    }

    fn event(key: FlowKey, pid: u32, kind: EtwEventKind, time_us: u64) -> EtwEvent {
        EtwEvent {
            flow_key: key,
            pid,
            kind,
            size: 0,
            capture_time_us: time_us,
        }
    }

    #[test]
    fn test_send_registers_new_connection() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Udp);
        owners.observe(&event(key, 1111, EtwEventKind::Send, 1_000_000));
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_receive_registers_new_connection() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Receive, 1_000_000));
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_stale_send_from_different_pid_ignored() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 2_000_000));
        owners.observe(&event(key, 2222, EtwEventKind::Send, 1_000_000));
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_send_current_pid_updates_timestamp() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 1_000_000));
        owners.observe(&event(key, 1111, EtwEventKind::Send, 3_000_000));

        // Отключение старше последнего Send не должно сбрасывать владельца.
        owners.observe(&event(key, 1111, EtwEventKind::Disconnect, 2_000_000));
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_old_connect_after_disconnect_ignored() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 1_000_000));
        owners.observe(&event(key, 1111, EtwEventKind::Disconnect, 3_000_000));
        owners.observe(&event(key, 2222, EtwEventKind::Connect, 2_000_000));
        assert_eq!(owners.owner(&key), None);

        // Даже совпадающая метка не является более новым Connect.
        owners.observe(&event(key, 2222, EtwEventKind::Connect, 3_000_000));
        assert_eq!(owners.owner(&key), None);

        owners.observe(&event(key, 2222, EtwEventKind::Connect, 4_000_000));
        assert_eq!(owners.owner(&key), Some(2222));
    }

    #[test]
    fn test_send_receive_do_not_restore_owner_after_pid_conflict() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);
        owners.observe(&event(key, 1111, EtwEventKind::Send, 1_000_000));
        assert_eq!(owners.owner(&key), Some(1111));

        owners.observe(&event(key, 2222, EtwEventKind::Receive, 2_000_000));
        assert_eq!(owners.owner(&key), None);

        owners.observe(&event(key, 1111, EtwEventKind::Send, 3_000_000));
        assert_eq!(owners.owner(&key), None);

        owners.observe(&event(key, 2222, EtwEventKind::Receive, 4_000_000));
        assert_eq!(owners.owner(&key), None);

        owners.observe(&event(key, 2222, EtwEventKind::Connect, 5_000_000));
        assert_eq!(owners.owner(&key), Some(2222));
    }

    #[test]
    fn test_fresh_record_preserved() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);

        // Добавляем запись с timestamp=100_000_000
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 100_000_000));

        let now_us = 200_000_000;
        let removed = owners.prune_expired(now_us);

        // Разница 100_000_000 < TTL (120_000_000), запись должна сохраниться
        assert_eq!(removed, 0);
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_boundary_ttl_removed() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);

        // Добавляем запись с timestamp=now - TTL
        let now_us = 200_000_000;
        let ttl = FLOW_OWNER_TTL_US;
        owners.observe(&event(key, 1111, EtwEventKind::Connect, now_us - ttl));

        let removed = owners.prune_expired(now_us);

        // Разница == TTL, запись должна быть удалена
        assert_eq!(removed, 1);
        assert!(owners.owner(&key).is_none());
    }

    #[test]
    fn test_expired_record_pid_zero_removed() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);

        // 1. Создаём TCP-соединение через Connect с PID=1111 и timestamp=1_000_000
        owners.observe(&event(key, 1111, EtwEventKind::Connect, 1_000_000));

        // 2. Передаём Disconnect с PID=1111 и timestamp=2_000_000
        owners.observe(&event(key, 1111, EtwEventKind::Disconnect, 2_000_000));

        // 3. Проверяем наличие записи (0, 2_000_000) в карте owners
        assert!(owners.owners.contains_key(&key));
        assert_eq!(
            owners.owners.get(&key).map(|(pid, ts)| (*pid, *ts)),
            Some((0, 2_000_000))
        );

        // 4. Вызываем prune_expired с now_us=122_000_000
        let now_us = 122_000_000;
        let removed = owners.prune_expired(now_us);

        // 5. Проверяем отсутствие ключа через contains_key()
        assert!(!owners.owners.contains_key(&key));
        assert_eq!(removed, 1);
    }

    #[test]
    fn test_future_timestamp_preserved() {
        let mut owners = FlowOwners::new();
        let key = sample_key(Protocol::Tcp);

        // Добавляем запись с timestamp > now_us (будущее время)
        let now_us = 200_000_000;
        owners.observe(&event(key, 1111, EtwEventKind::Connect, now_us + 1_000_000));

        let removed = owners.prune_expired(now_us);

        // Запись с timestamp > now_us должна сохраниться (возраст отрицательный)
        assert_eq!(removed, 0);
        assert_eq!(owners.owner(&key), Some(1111));
    }

    #[test]
    fn test_max_flow_owners_limit() {
        let mut owners = FlowOwners::new();

        for i in 0..MAX_FLOW_OWNERS {
            let key = FlowKey {
                local_port: (10000 + i) as u16,
                ..sample_key(Protocol::Tcp)
            };

            owners.observe(&event(key, 1111, EtwEventKind::Connect, 1_000_000));
        }

        assert_eq!(owners.owners.len(), MAX_FLOW_OWNERS);

        let extra_key = FlowKey {
            local_port: 30000,
            ..sample_key(Protocol::Tcp)
        };

        owners.observe(&event(extra_key, 2222, EtwEventKind::Connect, 2_000_000));

        assert_eq!(owners.owners.len(), MAX_FLOW_OWNERS);
        assert!(!owners.owners.contains_key(&extra_key));
    }

    #[test]
    fn test_update_existing_owner() {
        let mut owners = FlowOwners::new();
        for i in 0..MAX_FLOW_OWNERS {
            let key = FlowKey {
                protocol: Protocol::Tcp,
                local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
                local_port: (10000 + i) as u16,
                remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
                remote_port: 443,
            };
            owners.observe(&EtwEvent {
                flow_key: key,
                pid: 1111,
                kind: EtwEventKind::Connect,
                size: 64,
                capture_time_us: 1_000_000,
            });
        }

        let target_key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 10000,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };

        owners.observe(&EtwEvent {
            flow_key: target_key,
            pid: 2222,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 2_000_000,
        });

        assert_eq!(owners.owner(&target_key), Some(2222));
        assert_eq!(owners.owners.len(), MAX_FLOW_OWNERS);
    }

    #[test]
    fn test_prune_and_reinsert() {
        let mut owners = FlowOwners::new();
        for i in 0..MAX_FLOW_OWNERS {
            let key = FlowKey {
                protocol: Protocol::Tcp,
                local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
                local_port: (10000 + i) as u16,
                remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
                remote_port: 443,
            };
            owners.observe(&EtwEvent {
                flow_key: key,
                pid: 1111,
                kind: EtwEventKind::Connect,
                size: 64,
                capture_time_us: 1_000_000,
            });
        }

        let removed = owners.prune_expired(121_000_000);
        assert_eq!(removed, MAX_FLOW_OWNERS);
        assert_eq!(owners.owners.len(), 0);

        let new_key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 30000,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };
        owners.observe(&EtwEvent {
            flow_key: new_key,
            pid: 3333,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: 122_000_000,
        });

        assert_eq!(owners.owner(&new_key), Some(3333));
    }

    #[test]
    fn test_remove_pid_deletes_only_target_owner() {
        let mut owners = FlowOwners::new();
        let key1 = sample_key(Protocol::Tcp);
        let key2 = FlowKey {
            local_port: 51001,
            ..sample_key(Protocol::Tcp)
        };

        let key3 = FlowKey {
            local_port: 51002,
            ..sample_key(Protocol::Tcp)
        };

        owners.observe(&event(key1, 1111, EtwEventKind::Connect, 1_000_000));
        owners.observe(&event(key2, 2222, EtwEventKind::Connect, 1_000_000));

        // Третий поток: Connect с PID=1111, затем Disconnect сбрасывает владельца в PID=0
        owners.observe(&event(key3, 1111, EtwEventKind::Connect, 2_000_000));
        owners.observe(&event(key3, 1111, EtwEventKind::Disconnect, 3_000_000));

        // Запись с PID=0 существует в таблице
        assert_eq!(
            owners.owners.get(&key3).map(|(pid, ts)| (*pid, *ts)),
            Some((0, 3_000_000))
        );

        // PID=0 не удаляет записи
        assert_eq!(owners.remove_pid(0), 0);
        assert_eq!(owners.owner(&key1), Some(1111));
        // Сброшенная запись с PID=0 сохраняется и после remove_pid(0)
        assert_eq!(
            owners.owners.get(&key3).map(|(pid, ts)| (*pid, *ts)),
            Some((0, 3_000_000))
        );

        // Удаляются только записи владельца 1111
        assert_eq!(owners.remove_pid(1111), 1);
        assert_eq!(owners.owner(&key1), None);
        assert!(!owners.owners.contains_key(&key1));
        assert_eq!(owners.owner(&key2), Some(2222));
        // Сброшенная запись с PID=0 не принадлежит владельцу 1111 и сохраняется
        assert_eq!(
            owners.owners.get(&key3).map(|(pid, ts)| (*pid, *ts)),
            Some((0, 3_000_000))
        );

        // Повторное удаление того же PID ничего не находит
        assert_eq!(owners.remove_pid(1111), 0);

        // Удалённое соединение можно зарегистрировать заново
        owners.observe(&event(key1, 1111, EtwEventKind::Connect, 2_000_000));
        assert_eq!(owners.owner(&key1), Some(1111));
    }
}
