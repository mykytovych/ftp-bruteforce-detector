"""Console (Ukrainian) and JSON reports."""

from __future__ import annotations

import json

from .models import AnalysisResult, AttackType, Detection, Severity, iso

ATTACK_NAMES = {
    AttackType.BRUTE_FORCE: "Брутфорс (швидкий підбір паролів)",
    AttackType.PASSWORD_SPRAYING: "Password spraying (розпилення паролів)",
    AttackType.LOW_AND_SLOW: "Low-and-slow (повільний прихований підбір)",
    AttackType.DISTRIBUTED: "Розподілена атака (багато джерел → один сервер)",
}
SEVERITY_NAMES = {
    Severity.LOW: "Низька",
    Severity.MEDIUM: "Середня",
    Severity.HIGH: "Висока",
    Severity.CRITICAL: "КРИТИЧНА",
}
REASON_NAMES = {
    "repeated_single_credential": "повторення одного й того самого облікового запису",
    "insufficient_credential_diversity": "недостатня різноманітність облікових даних",
}
WIDTH = 78


def _row(label: str, value) -> str:
    return f"    {label + ':':<42}{value}"


def _filter_lines(filters: dict[str, str], successful: bool = True) -> list[str]:
    """Display filters, one per line and unwrapped, so that they can be copied into Wireshark."""
    lines = ["    Фільтри Wireshark (display filter):"]
    for key, label in (("all", "увесь FTP-трафік атаки"), ("failed_logins", "лише невдалі входи (530)"),
                       ("successful_logins", "лише успішні входи (230)")):
        if key != "successful_logins" or successful:
            lines += [f"      # {label}", f"      {filters[key]}"]
    return lines


def _detection_lines(i: int, d: Detection) -> list[str]:
    lines = [
        f"[!] Виявлено атаку №{i}: {ATTACK_NAMES[d.attack_type]}",
        _row("Серйозність", SEVERITY_NAMES[d.severity]),
        _row("Джерела атаки", ", ".join(d.sources) if len(d.sources) <= 6
             else f"{', '.join(d.sources[:6])} … (усього {len(d.sources)})"),
        _row("Цільовий сервер", f"{d.server_ip}:{d.server_port}"),
        _row("Початок", iso(d.start_ts)),
        _row("Кінець", iso(d.end_ts)),
        _row("Тривалість, с", f"{d.duration_s:.1f}"),
        _row("Невдалих спроб входу", d.failed_attempts),
        _row("Спроб/с", f"{d.attempts_per_sec:.2f}"),
        _row("Медіанний інтервал між спробами, с", f"{d.median_gap_s:.2f}"),
        _row("Кількість TCP-потоків", d.tcp_streams),
        _row("Унікальних логінів", d.unique_users),
        _row("Унікальних хешів паролів", d.unique_password_hashes),
        _row("Цільові логіни", ", ".join(d.targeted_users[:10]) or "—"),
        _row("Скомпрометовано", "ТАК" if d.compromised else "ні"),
    ]
    if d.compromised:
        c = d.compromise
        for s in c.successful_logins:
            lines.append(_row("Успішний вхід (230)",
                              f"{s['time']} {s['source_ip']} як '{s['username']}' "
                              f"після {s['failures_before']} невдач"))
        lines.append(_row("Файлових команд після входу", c.post_compromise_commands))
        if c.commands_by_type:
            lines.append(_row("  розподіл за командами",
                              ", ".join(f"{k}×{v}" for k, v in c.commands_by_type.items())))
    return lines + _filter_lines(d.wireshark_filters(), successful=d.compromised)


def render_console(result: AnalysisResult) -> str:
    st, meta = result.stats, result.meta
    out = ["=" * WIDTH, "ЗВІТ ПРО АНАЛІЗ FTP-ТРАФІКУ".center(WIDTH), "=" * WIDTH]
    out += [
        _row("Вхідні дані", f"{meta.get('file', '—')} ({meta.get('format', '—')})"),
        _row("Порти FTP", ", ".join(map(str, meta.get("ports", [])))),
        _row("Проаналізовано FTP-пакетів", st["ftp_events"]),
        _row("TCP-потоків", st["tcp_streams"]),
        _row("Спроб автентифікації", f"{st['login_attempts']} "
             f"(невдалих: {st['failed_logins']}, успішних: {st['successful_logins']})"),
        *([_row("Відкинуто ретрансмісій TCP", f"{st['retransmissions_dropped']} "
                f"({st['retransmitted_bytes']} байт)")]
          if st.get("retransmissions_dropped") is not None else []),
        _row("Час аналізу, с", st["analysis_time_s"]),
        "-" * WIDTH,
    ]
    if not result.detections:
        out.append("[+] Атак підбору паролів не виявлено.")
    for i, d in enumerate(result.detections, 1):
        out += _detection_lines(i, d)
        out.append("-" * WIDTH)
    for s in result.suppressed:
        out += [
            f"[i] Ігноровано (імовірне хибне спрацювання): {s.client_ip} → {s.server_ip}:{s.server_port}",
            _row("Причина", REASON_NAMES.get(s.reason, s.reason)),
            _row("Невдалих спроб / унікальних облікових даних", f"{s.failed_attempts} / {s.unique_credentials}"),
            *_filter_lines(s.wireshark_filters(), successful=False)[:3],
            "-" * WIDTH,
        ]
    if result.detections:
        n_comp = sum(d.compromised for d in result.detections)
        out.append(f"ПІДСУМОК: виявлено атак — {len(result.detections)}; "
                   f"зі скомпрометованим обліковим записом — {n_comp}.")
    return "\n".join(out)


def render_json(result: AnalysisResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def save_json(result: AnalysisResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_json(result) + "\n")
