import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import paired
from csv_modes import scope


ok = True


def check(cond, msg):
    global ok
    print(('OK' if cond else 'FAIL') + ': ' + msg)
    if not cond:
        ok = False


def pkt(t, outgoing, size=100, flags=0):
    return (t, outgoing, size, flags)


# ---------- udp_metrics() unit tests ----------

# 1. Normal bidirectional UDP exchange — not candidate
m = paired.udp_metrics([pkt(1.0, True), pkt(1.1, False), pkt(2.0, True), pkt(2.1, False)])
check(m['UdpReplyRatio'] == 1.0, '1. normal UDP: reply ratio 1.0')
check(m['UdpSuspicious'] is False, '1. normal UDP: not suspicious')
check(m['UdpAsymmetric'] is False, '1. normal UDP: not asymmetric')

# 2. Asymmetric UDP with continuing replies — UdpAsymmetric=True, UdpSuspicious=False
packets = []
for i in range(20):
    packets.append(pkt(float(i), True))          # 20 sent over 20 seconds
packets.append(pkt(0.5, False))                  # 1 received
packets.append(pkt(19.5, False))                 # 1 received (ratio 2/20 = 0.10)
m = paired.udp_metrics(packets)
check(m['UdpAsymmetric'] is True, '2. asymmetric UDP: UdpAsymmetric=True')
check(m['UdpSuspicious'] is False, '2. asymmetric UDP: UdpSuspicious=False (replies exist)')
check(abs(m['UdpReplyRatio'] - 0.10) < 1e-9, '2. asymmetric UDP: reply ratio 0.10')

# 3. Continuous UDP without replies — UdpSuspicious=True
packets = [pkt(float(i), True) for i in range(20)]
m = paired.udp_metrics(packets)
check(m['UdpSuspicious'] is True, '3. no-reply UDP: UdpSuspicious=True')
check(m['UdpNoReply'] is True, '3. no-reply UDP: UdpNoReply=True')
check(m['UdpReplyStopped'] is False, '3. no-reply UDP: UdpReplyStopped=False (no last RX)')

# 4. Reply stopped while sending continues — UdpReplyStopped=True
packets = [pkt(0.0, True), pkt(0.5, False)]          # early exchange
for i in range(10):
    packets.append(pkt(10.0 + i * 0.4, True))        # 10 sent after last RX over 3.6s
m = paired.udp_metrics(packets)
check(m['UdpReplyStopped'] is True, '4. reply stopped: UdpReplyStopped=True')
check(m['UdpSuspicious'] is True, '4. reply stopped: UdpSuspicious=True')
check(m['UdpTailPackets'] == 10, '4. reply stopped: 10 tail packets')
check(m['UdpTailSeconds'] >= 3.0, '4. reply stopped: tail >= 3s')

# 5. Empty packet list — no exceptions
try:
    m = paired.udp_metrics([])
    check(True, '5. empty packet list: no exception')
    check(m['UdpSuspicious'] is False, '5. empty packet list: not suspicious')
    check(m['UdpReplyRatio'] == 0.0, '5. empty packet list: zero ratio')
except Exception as e:
    check(False, '5. empty packet list: raised ' + type(e).__name__)

# 6. No outgoing packets — no division by zero
try:
    m = paired.udp_metrics([pkt(1.0, False), pkt(2.0, False)])
    check(True, '6. no outgoing packets: no exception')
    check(m['UdpReplyRatio'] == 0.0, '6. no outgoing packets: zero ratio')
    check(m['UdpNoReply'] is False, '6. no outgoing packets: UdpNoReply=False')
except ZeroDivisionError:
    check(False, '6. no outgoing packets: division by zero')

# ---------- metrics() with proto=17 ----------

# 7. metrics() returns UDP fields for UDP proto
m = paired.metrics(17, [pkt(1.0, True), pkt(1.1, False)])
for key in ('UdpReplyRatio', 'UdpTailPackets', 'UdpTailSeconds', 'UdpNoReply',
            'UdpAsymmetric', 'UdpReplyStopped', 'UdpSuspicious'):
    check(key in m, '7. metrics() has field ' + key)

# 8. metrics() with TCP proto — UDP fields have neutral defaults
m = paired.metrics(6, [(1.0, True, 100, 0x02)], observed='')
check(m.get('UdpReplyRatio') is None, '8. TCP metrics: UdpReplyRatio None')
check(m.get('UdpSuspicious') is False, '8. TCP metrics: UdpSuspicious False')

# ---------- correlate_udp_attempts() unit tests ----------

def make_row(process='app.exe', ip='93.184.216.34', port='15068', local_port='57257',
             matched=True, ambiguous=False, scope_val='Публичный IPv4',
             udp_suspicious=True, match='5-tuple + время', source='Поток PCAP',
             protocol='UDP', proxy_issue=False):
    return {
        'Source': source, 'Protocol': protocol, 'Matched': matched, 'Ambiguous': ambiguous,
        'Scope': scope_val, 'UdpSuspicious': udp_suspicious, 'Process': process,
        'IP': ip, 'Port': port, 'LocalPort': local_port, 'Match': match,
        'ProxyIssue': proxy_issue, 'Candidate': False, 'NeedsAttention': False,
        'UdpRepeatedAttempts': 0, 'Recommendation': '', 'Finding': '',
    }

# 9. Single suspicious UDP — not candidate (only 1 unique local port)
rows = [make_row(local_port='57257')]
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is False, '9. single suspicious: not candidate')
check(rows[0]['ProxyIssue'] is False, '9. single suspicious: ProxyIssue=False')

# 10. Two suspicious connections, different local ports — candidate
rows = [
    make_row(local_port='57257'),
    make_row(local_port='57258'),
]
paired.correlate_udp_attempts(rows)
check(all(r['Candidate'] is True for r in rows), '10. two local ports: all candidates')
check(all(r['ProxyIssue'] is True for r in rows), '10. two local ports: all ProxyIssue=True')
check(all(r['NeedsAttention'] is True for r in rows), '10. two local ports: all NeedsAttention=True')
check(all(r['UdpRepeatedAttempts'] == 2 for r in rows), '10. two local ports: count=2')
check(all(r['Recommendation'] == 'Сравнить подключение напрямую и через прокси' for r in rows),
      '10. two local ports: recommendation set')
msg = 'UDP: повторяющиеся подозрительные попытки подключения к одному серверу'
check(all(msg in r['Finding'] for r in rows), '10. two local ports: Finding message added')

# 11. Duplicates of one local port — not independent attempts
rows = [
    make_row(local_port='57257'),
    make_row(local_port='57257'),
]
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is False, '11. duplicate local port: not candidate')

# 12. Numeric and string port — same port
rows = [
    make_row(local_port=57257),
    make_row(local_port='57257'),
]
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is False, '12. int+str same port: only 1 unique, not candidate')

# 13. Different processes — not combined
rows = [
    make_row(process='app.exe', local_port='57257'),
    make_row(process='other.exe', local_port='57258'),
]
paired.correlate_udp_attempts(rows)
check(all(r['Candidate'] is False for r in rows), '13. different processes: not combined')

# 14. Different remote IP — not combined
rows = [
    make_row(ip='93.184.216.34', local_port='57257'),
    make_row(ip='8.8.8.8', local_port='57258'),
]
paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows),
      '14. different public IPs: not combined')

# 15. Different remote port — not combined
rows = [
    make_row(port='15068', local_port='57257'),
    make_row(port='15069', local_port='57258'),
]
paired.correlate_udp_attempts(rows)
check(all(r['Candidate'] is False for r in rows), '15. different remote port: not combined')

# 16. Fake-IP — not candidate
rows = [
    make_row(ip='198.18.0.1', scope_val='Fake-IP: нужен журнал Podkop', local_port=p)
    for p in ('57257', '57258')
]
paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows), '16. Fake-IP: not candidate')

# 17. Local IP — not candidate
rows = [
    make_row(ip='192.168.1.5', scope_val='Локальный/служебный адрес', local_port=p)
    for p in ('57257', '57258')
]
paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows), '17. local IP: not candidate')

# 18. Ambiguous process mapping — not candidate
rows = [
    make_row(ambiguous=True, local_port=p)
    for p in ('57257', '57258')
]
paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows), '18. ambiguous: not candidate')

# 19. NetLimiter match — not boosted by new algorithm
rows = [
    make_row(match='Только IP; слабая привязка NetLimiter', local_port=p)
    for p in ('57257', '57258')
]
paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows), '19. NetLimiter: not candidate')

# 20. Repeated correlation call — no duplicate diagnostic messages
rows = [
    make_row(local_port='57257'),
    make_row(local_port='57258'),
]
paired.correlate_udp_attempts(rows)
finding_after_first = rows[0]['Finding']
paired.correlate_udp_attempts(rows)
check(rows[0]['Finding'] == finding_after_first, '20. repeat call: no duplicate messages')
check(rows[0]['Finding'].count(msg) == 1, '20. repeat call: message appears once')

# ---------- build_proxy_table() unit tests ----------

# 21. UDP reasons added to proxy table issues
rows = [
    make_row(local_port='57257', proxy_issue=True),
    make_row(local_port='57258', proxy_issue=True),
]
paired.correlate_udp_attempts(rows)
proxy_rows, _, _ = paired.build_proxy_table(rows)
check(len(proxy_rows) == 1, '21. proxy table: one group')
g = proxy_rows[0]
check(
    'Повторные подозрительные UDP-подключения (2)' in g['Краткая причина'],
    '21. proxy table: repeated UDP reason present'
)
check(g['Действие'] == 'Сравнить подключение напрямую и через прокси',
      '21. proxy table: action for repeated UDP')

# 22. Asymmetry alone does not make candidate via correlate_udp_attempts
rows = [
    make_row(local_port=p, udp_suspicious=False)
    for p in ('57257', '57258')
]
for r in rows:
    r['UdpAsymmetric'] = True

paired.correlate_udp_attempts(rows)
check(all(not r['Candidate'] for r in rows),
      '22. asymmetry alone: not candidate')

# 23. UDP threshold boundary tests

m = paired.udp_metrics([
    pkt(float(i), True) for i in range(19)
])
check(not m['UdpSuspicious'],
      '23. boundary: 19 packets')

m = paired.udp_metrics([
    pkt(i * 5.0 / 19, True) for i in range(20)
])
check(m['UdpSuspicious'],
      '24. boundary: 20 packets over 5 seconds')
check(m['UdpTailSeconds'] == 5.0,
      '24. boundary: no-reply duration')

m = paired.udp_metrics([
    pkt(i * 4.9 / 19, True) for i in range(20)
])
check(not m['UdpSuspicious'],
      '25. boundary: duration below 5 seconds')

m = paired.udp_metrics(
    [pkt(0.0, True), pkt(0.5, False)]
    + [pkt(1.0 + i * 0.5, True) for i in range(9)]
)
check(not m['UdpReplyStopped'],
      '26. boundary: 9 tail packets')

m = paired.udp_metrics(
    [pkt(0.0, True), pkt(0.5, False)]
    + [pkt(1.0 + i * 3.0 / 9, True)
       for i in range(10)]
)
check(m['UdpReplyStopped'],
      '27. boundary: 10 tail packets over 3 seconds')

m = paired.udp_metrics(
    [pkt(0.0, True), pkt(0.5, False)]
    + [pkt(60.0 + i * 0.1, True)
       for i in range(10)]
)
check(not m['UdpReplyStopped'],
      '28. long pause followed by short burst')

# 29. Single strong UDP anomaly becomes candidate
rows = [make_row(udp_suspicious=True)]
for r in rows:
    r['UdpAsymmetric'] = True
    r['UdpReplyStopped'] = True
rows[0]['UdpTailPackets'] = 119
rows[0]['UdpTailSeconds'] = 24.482
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is True, '29. single strong anomaly: candidate')

rows = [make_row(udp_suspicious=True)]
for r in rows:
    r['UdpAsymmetric'] = True
    r['UdpReplyStopped'] = True
rows[0]['UdpTailPackets'] = 49
rows[0]['UdpTailSeconds'] = 24.482
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is False, '29b. single anomaly below threshold: not candidate')

rows = [make_row(udp_suspicious=True)]
for r in rows:
    r['UdpAsymmetric'] = True
    r['UdpReplyStopped'] = True
rows[0]['UdpTailPackets'] = 119
rows[0]['UdpTailSeconds'] = 9.9
paired.correlate_udp_attempts(rows)
check(rows[0]['Candidate'] is False, '29c. single anomaly below duration: not candidate')

print('ALL_OK' if ok else 'ALL_FAIL')
sys.exit(0 if ok else 1)
