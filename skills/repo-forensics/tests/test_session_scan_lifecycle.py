"""SessionStart timing and persistence, using only inert scanner results."""

import json
from pathlib import Path

import pytest

from test_session_scan import change_plugin, create_plugin, mock_home, session_scan, session_start, tmp_dir


@pytest.fixture
def changed_items(mock_home, monkeypatch, capsys):
    cache = Path(mock_home, '.claude', 'plugins', 'cache')
    dirs = [create_plugin(cache, name) for name in ('a', 'b', 'c', 'd')]
    monkeypatch.setattr(session_scan, 'discover_items',
                        lambda: [(d, Path(d).name, 'plugin') for d in dirs])
    monkeypatch.setattr(session_scan, '_kill_stale_scanners', lambda: None)
    monkeypatch.setattr(session_scan, 'scan_item', lambda *args: [])
    session_start(monkeypatch, capsys)
    for directory in dirs:
        change_plugin(directory, '// changed benign comment')
    return [f'plugin:{d}' for d in dirs]


def test_deep_budget_keeps_headroom_below_marketplace_hook_timeout():
    root = Path(__file__).resolve().parents[3]
    for install in (root, root / 'plugins' / 'repo-forensics'):
        hooks = json.loads((install / 'hooks' / 'hooks.json').read_text(encoding='utf-8'))
        entry = next(h for group in hooks['hooks']['SessionStart'] for h in group['hooks']
                     if 'run_session_scan.sh' in h['command'])
        assert session_scan.DEEP_SCAN_TIMEOUT_TOTAL + 5 <= entry['timeout']


def test_discovery_time_counts_against_deadline(changed_items, monkeypatch, capsys):
    calls = []
    clock = [100.0]
    discover = session_scan.discover_items

    def slow_discovery():
        clock[0] += 17
        return discover()

    monkeypatch.setattr(session_scan.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(session_scan, 'discover_items', slow_discovery)
    monkeypatch.setattr(session_scan, 'deep_scan_item', lambda *a, **kw: calls.append(a) or [])
    out = session_start(monkeypatch, capsys)
    assert calls == []
    assert 'budget exhausted' in out
    assert not (set(changed_items) & session_scan.load_baseline()['items'].keys())


def test_interruption_keeps_clean_progress_and_attempts_without_losing_warnings(
        changed_items, monkeypatch, capsys):
    class Interrupted(Exception):
        pass

    def interrupted_scan(directory, label, kind, *, timeout, adjudication_sink, uncleared_sink):
        assert timeout == session_scan.DEEP_SCAN_TIMEOUT_PER_ITEM
        if label == 'a':
            return []
        if label == 'b':
            return ['[MEDIUM] Synthetic scanner notice']
        if label == 'c':
            uncleared_sink.append(f'{kind}:{directory}')
            return ['test scanner reached no verdict']
        raise Interrupted

    monkeypatch.setattr(session_scan, 'deep_scan_item', interrupted_scan)
    with pytest.raises(Interrupted):
        session_scan.main([])
    baseline = session_scan.load_baseline()
    a, b, c, d = changed_items
    assert set(baseline['items']) == {a}
    assert baseline['uncleared'][c]['attempts'] == 1
    assert b not in baseline['items'] and d not in baseline['items']

    calls = []

    def finish(directory, label, kind, **kwargs):
        calls.append(f'{kind}:{directory}')
        return ['[MEDIUM] Synthetic scanner notice'] if label == 'b' else []

    monkeypatch.setattr(session_scan, 'deep_scan_item', finish)
    assert 'Synthetic scanner notice' in session_start(monkeypatch, capsys)
    assert calls == [b, c, d]
    assert set(session_scan.load_baseline()['items']) == set(changed_items)


def test_deferred_item_does_not_get_a_shortened_attempt(changed_items, monkeypatch, capsys):
    clock = [100.0]
    calls = []

    def scan(directory, label, kind, *, timeout, adjudication_sink, uncleared_sink):
        calls.append((f'{kind}:{directory}', timeout))
        clock[0] += timeout
        uncleared_sink.append(f'{kind}:{directory}')
        return ['test scanner reached no verdict']

    monkeypatch.setattr(session_scan.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(session_scan, 'deep_scan_item', scan)
    assert 'budget exhausted' in session_start(monkeypatch, capsys)
    assert calls == [(changed_items[0], session_scan.DEEP_SCAN_TIMEOUT_PER_ITEM)]
    assert set(session_scan.load_baseline()['uncleared']) == {changed_items[0]}


@pytest.mark.parametrize('adapter', ['claude', 'cursor'])
def test_output_failure_leaves_findings_pending(changed_items, monkeypatch, capsys, adapter):
    def scan(directory, label, kind, **kwargs):
        return ['[MEDIUM] Synthetic scanner notice'] if label == 'b' else []

    def unavailable_output(*args, **kwargs):
        assert kwargs.get('flush') is True
        raise BrokenPipeError

    monkeypatch.setattr(session_scan, 'deep_scan_item', scan)
    with monkeypatch.context() as context:
        context.setattr(session_scan, 'print', unavailable_output, raising=False)
        with pytest.raises(SystemExit):
            session_scan.main(['--adapter', adapter])
    assert set(session_scan.load_baseline()['items']) == {
        changed_items[0], *changed_items[2:],
    }
    with pytest.raises(SystemExit):
        session_scan.main(['--adapter', adapter])
    output = capsys.readouterr().out
    if adapter == 'cursor':
        output = json.loads(output)['additional_context']
    assert 'Synthetic scanner notice' in output
    assert set(session_scan.load_baseline()['items']) == set(changed_items)


def test_deferred_empty_root_is_checked_next_time(changed_items, monkeypatch, capsys):
    key = changed_items[0]
    directory = Path(key.split(':', 1)[1])
    for path in directory.iterdir():
        path.unlink()
    with monkeypatch.context() as low_budget:
        low_budget.setattr(session_scan, 'DEEP_SCAN_TIMEOUT_TOTAL', 1)
        assert 'budget exhausted' in session_start(monkeypatch, capsys)
    calls = []
    monkeypatch.setattr(session_scan, 'deep_scan_item', lambda d, *a, **kw: calls.append(d) or [])
    session_start(monkeypatch, capsys)
    assert calls[0] == str(directory)
    assert session_scan.load_baseline()['items'][key] == {}


def test_later_work_gets_a_full_attempt_after_slow_item_reaches_retry_limit(
        changed_items, monkeypatch, capsys):
    clock = [100.0]
    calls = []

    def scan(directory, label, kind, *, timeout, adjudication_sink, uncleared_sink):
        assert timeout == session_scan.DEEP_SCAN_TIMEOUT_PER_ITEM
        calls.append(label)
        if label == 'a':
            clock[0] += timeout
            uncleared_sink.append(f'{kind}:{directory}')
            return ['test scanner reached no verdict']
        return []

    monkeypatch.setattr(session_scan.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(session_scan, 'deep_scan_item', scan)
    for _ in range(session_scan.UNCLEARED_MAX_ATTEMPTS):
        assert 'budget exhausted' in session_start(monkeypatch, capsys)
    assert 're-scan paused' in session_start(monkeypatch, capsys)
    assert calls == (['a'] * session_scan.UNCLEARED_MAX_ATTEMPTS) + ['b', 'c', 'd']
    assert set(session_scan.load_baseline()['items']) == set(changed_items[1:])
