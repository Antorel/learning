"""Локальная панель AuthCorrelator."""

import json
from collections import Counter
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from authcorrelator.experiments import load_dataset, parameters, run_experiments
from authcorrelator.logging_config import configure_logging
from authcorrelator.replay import DEFAULT_RULES
from authcorrelator.sigma import load_rules
from authcorrelator.ui import analyze, import_uploads, synthesize

ROOT = Path(__file__).resolve().parent
PAGES = ("Датасет", "Правила", "Обнаружения", "Метрики", "Эксперименты")
ORIGINS = {"demo": "Демонстрация · синтетика", "tuning": "Настройка · синтетика",
           "test": "Итоговый test · синтетика", "real": "Системные журналы",
           "example": "Учебные образцы журналов"}
METRIC_COLUMNS = {
    "rule_name": "Правило", "precision": "Precision", "recall": "Recall", "f1": "F1",
    "tp": "TP", "fp": "FP", "fn": "FN", "mean_latency_seconds": "Средняя задержка, с",
    "median_latency_seconds": "Медианная задержка, с", "fp_per_hour": "FP/час",
    "raw_alerts": "Сырые", "deduplicated_alerts": "После подавления",
    "suppressed_alerts": "Подавлено", "repeated_alerts": "Повторы эпизодов",
    "insufficient_history": "Недостаточная история S05",
    "missed_with_insufficient_history": "Пропущено с недостаточной историей S05",
}
ERRORS = (ValueError, OSError, TypeError, KeyError, OverflowError)
STATE = st.session_state


def set_dataset(dataset, report=None):
    STATE.dataset = dataset
    STATE.import_report = report
    STATE.pop("analysis", None)


def perform(action, callback):
    logger = configure_logging()
    try:
        with st.spinner(action):
            callback()
    except ERRORS as error:
        logger.error("Операция интерфейса завершилась ошибкой.")
        st.error(f"Операция прервана. {error}")
        return
    logger.info("Операция интерфейса завершена.")


def event_table(events):
    frame = pd.DataFrame([event.to_dict() for event in events]).rename(columns={
        "timestamp": "Время UTC", "platform": "Платформа", "service": "Сервис", "hostname": "Хост",
        "source_ip": "IP источника", "username": "Пользователь", "outcome": "Исход",
        "original_event_id": "Код журнала", "logon_type": "Тип входа", "event_id": "ID события",
    })
    if "Исход" in frame:
        frame["Исход"] = frame["Исход"].map({"success": "Успех", "failure": "Отказ"})
    st.dataframe(frame, hide_index=True, height=290)


def dataset_page():
    with st.form("generate"):
        left, middle, right = st.columns(3)
        split = left.selectbox("Тип синтетического набора", ["demo", "tuning", "test"], format_func=ORIGINS.get)
        seed = middle.number_input("Seed", min_value=0, max_value=2**31 - 1, value=42, step=1)
        volume = right.number_input("Фоновые события", min_value=41, max_value=100000, value=600, step=1)
        generate = st.form_submit_button("Сгенерировать")
    if generate:
        perform("Генерация событий", lambda: set_dataset(synthesize(split, seed, volume)))
    with st.expander("Импорт журналов"):
        st.caption("Выберите JSONL из коллекторов AuthCorrelator. Проверьте соответствие файла платформе.")
        windows = st.file_uploader("Windows Security", type="jsonl", accept_multiple_files=True)
        linux = st.file_uploader("Linux SSH", type="jsonl", accept_multiple_files=True)
        example = st.checkbox("Это тестовые образцы", key="example_upload")
        if st.button("Импортировать журналы", disabled=not (windows or linux)):
            def import_data():
                dataset, report = import_uploads(windows, linux)
                if example:
                    dataset.split = "example"
                set_dataset(dataset, report)
                if not dataset.events:
                    st.warning("В выбранных файлах нет поддерживаемых событий.")
            perform("Импорт журналов", import_data)

    dataset = STATE.get("dataset")
    if dataset is None:
        st.info("Сгенерируйте события или загрузите выгрузку.")
        return
    st.subheader(ORIGINS[dataset.split])
    if dataset.seed is not None:
        st.caption(f"Seed {dataset.seed} · размеченных эпизодов {len(dataset.episodes)}")
    counts = Counter(event.platform for event in dataset.events)
    for column, label, value in zip(st.columns(4), ("События", "Длительность", "Windows", "Linux"),
                                    (len(dataset.events), f"{dataset.hours:.2f} ч", counts["windows"], counts["linux"])):
        column.metric(label, value)
    if report := STATE.get("import_report"):
        st.caption(" · ".join(f"{label} {report[key]}" for key, label in (
            ("imported", "Импортировано"), ("skipped", "Пропущено"), ("duplicates", "Дубликаты"),
            ("invalid", "Ошибки"),
        )))
    if dataset.events:
        limit = st.select_slider("Строк в таблице", [100, 500, 1000, 5000], value=100)
        event_table(dataset.events[:limit])


def rules_page(rules):
    by_id = {key: entry.rule for key, entry in {**rules.detections, **rules.correlations}.items()}
    st.dataframe([{"Правило": by_id[key].title, "MITRE ATT&CK": ", ".join(by_id[key].mitre_ids),
                   "Идентификатор": key} for key in rules.roots], hide_index=True)
    root = st.selectbox("Правило", rules.roots, format_func=lambda key: by_id[key].title)
    st.write(by_id[root].description)
    st.caption("MITRE ATT&CK · " + (", ".join(by_id[root].mitre_ids) or "N/A"))
    current = STATE.get("overrides", {}).get(root, parameters(rules, root))
    labels = {"threshold": "Порог", "window_s": "Окно, с", "inner_window_s": "Внутреннее окно, с",
              "warmup_s": "Накопление истории, с", "retention_s": "Хранение истории, с"}
    if current:
        with st.form(f"params-{root}"):
            config = {name: st.number_input(labels[name], min_value=1, max_value=max(604800, value),
                                            value=value, step=1) for name, value in current.items()}
            submitted = st.form_submit_button("Применить параметры")
        if submitted:
            if "warmup_s" in config and config["warmup_s"] >= config["retention_s"]:
                st.error("Хранение истории должно быть дольше периода накопления.")
            elif "inner_window_s" in config and config["inner_window_s"] > config["window_s"]:
                st.error("Внутреннее окно должно укладываться в общее окно.")
            else:
                STATE.setdefault("overrides", {})[root] = config
                STATE.pop("analysis", None)
                st.success("Параметры применены. Запустите корреляцию заново.")
    with st.expander("Исходные YAML"):
        for path in sorted(DEFAULT_RULES.glob("*.y*ml")):
            st.caption(path.name)
            st.code(path.read_text(encoding="utf-8"), language="yaml")


def detections_page(rules):
    dataset = STATE.get("dataset")
    if dataset is None or not dataset.events:
        st.info("Сначала подготовьте события в разделе «Датасет».")
        return
    speed = st.selectbox("Воспроизведение", [0, 600, 120, 30],
                         format_func=lambda rate: f"×{rate}" if rate else "Без задержек")
    if st.button("Запустить корреляцию", type="primary"):
        def correlate():
            bar = st.progress(0, text="Обработка потока")
            last = st.empty()
            try:
                STATE.analysis = analyze(
                    dataset, rules, STATE.get("overrides", {}), speed=speed, progress=bar.progress,
                    on_alert=lambda alert: last.caption(f"{alert.timestamp:%H:%M:%S} UTC · {alert.rule_name}"),
                )
            finally:
                bar.empty()
                last.empty()
        STATE.pop("analysis", None)
        perform("Корреляция событий", correlate)
    if "analysis" not in STATE:
        return
    alerts, _ = STATE.analysis
    if not alerts:
        st.info("Корреляция завершена. Алертов нет.")
        return
    events = {event.event_id: event for event in dataset.events}
    records = []
    for alert in alerts:
        trigger = events[alert.matched_event_ids[-1]]
        records.append({"Время UTC": alert.timestamp.strftime("%Y-%m-%d %H:%M:%S"), "Правило": alert.rule_name,
                        "Хост": trigger.hostname, "Пользователь": trigger.username, "Сервис": trigger.service,
                        "Важность": {"low": "Низкая", "medium": "Средняя", "high": "Высокая"}.get(
                            alert.severity, alert.severity),
                        "MITRE ATT&CK": ", ".join(alert.mitre_ids), "Алерт": alert.alert_id})
    columns = ("Правило", "Хост", "Пользователь", "Сервис")
    chosen = {field: column.multiselect(field, sorted({row[field] for row in records}), key=f"filter-{field}")
              for column, field in zip(st.columns(4), columns)}
    filtered = [row for row in records if all(not values or row[field] in values for field, values in chosen.items())]
    st.caption(f"Показано {len(filtered)} из {len(alerts)}")
    st.dataframe(filtered, hide_index=True, height=300)
    if filtered:
        options = {row["Алерт"]: f'{row["Время UTC"]} · {row["Правило"]} · {row["Пользователь"]} · {row["Алерт"][:8]}'
                   for row in filtered}
        identifier = st.selectbox("Связанные события", options, format_func=options.get)
        alert = next(alert for alert in alerts if alert.alert_id == identifier)
        event_table([events[key] for key in alert.matched_event_ids])


def metrics_page():
    sources = {}
    if "analysis" in STATE:
        sources["Текущий набор · " + ORIGINS[STATE.dataset.split]] = STATE.analysis[1]
    if "research" in STATE:
        sources["Полный test · настроенные правила"] = STATE.research["metrics"]
    if not sources:
        st.info("Запустите корреляцию или загрузите исследовательский отчёт.")
        return
    source = st.selectbox("Источник метрик", list(sources))
    rows = sources[source]
    table = pd.DataFrame(rows).reindex(columns=METRIC_COLUMNS).rename(columns=METRIC_COLUMNS)
    st.dataframe(table.map(lambda value: "N/A" if pd.isna(value) else
                           f"{value:.3f}" if isinstance(value, float) and not value.is_integer() else
                           str(int(value)) if isinstance(value, float) else value), hide_index=True)
    valid = table.dropna(subset=["Precision", "Recall", "F1"], how="all")
    if not valid.empty:
        st.plotly_chart(px.bar(valid, x="Правило", y=["Precision", "Recall", "F1"], barmode="group",
                             color_discrete_sequence=["#a989ff", "#47bd9e", "#e9a15a"],
                             labels={"value": "Доля", "variable": "Метрика"}, range_y=[0, 1.05]))
    profile = next((row for row in rows if row["rule_name"] == "new_source_success" and row["fp"]), None)
    if profile:
        st.warning(f"S05 · ложные срабатывания {profile['fp']}, Precision {profile['precision']:.2%}.")
    st.caption("TP считается по эпизодам в пределах каждого правила. Пропуски в таблице обозначены N/A.")


def experiments_page(rules):
    first, second = st.columns(2)
    if first.button("Загрузить сохранённый tuning/test"):
        def load():
            result = json.loads((ROOT / "reports/summary.json").read_text(encoding="utf-8"))
            if not all(result.get(key) for key in ("metrics", "experiments", "evasion_comparison", "selected")):
                raise ValueError("В отчёте отсутствуют обязательные разделы.")
            STATE.research = result
        perform("Загрузка результатов", load)
    if second.button("Пересчитать tuning/test"):
        def calculate():
            tuning = load_dataset(ROOT / "data/synthetic/tuning", "tuning")
            test = load_dataset(ROOT / "data/synthetic/test", "test")
            result = run_experiments(tuning, test, rules)
            result["rules_yaml"] = {file.name: file.read_text(encoding="utf-8")
                                   for file in sorted(DEFAULT_RULES.glob("*.y*ml"))}
            STATE.research = result
        perform("Перебор параметров и оценка", calculate)
    if "research" not in STATE:
        st.info("Загрузите сохранённый отчёт или запустите расчёт на локальных наборах.")
        return
    result = STATE.research
    st.subheader("Настройка на tuning")
    tuning = [row for row in result["experiments"] if row["phase"] == "tuning"
              and "threshold" in row["parameters"]]
    name = st.selectbox("Правило эксперимента", sorted({row["rule_name"] for row in tuning}))
    selected = result["selected"][name]
    for axis, fixed, label in (("threshold", "window_s", "Порог"), ("window_s", "threshold", "Окно, с")):
        rows = [dict(row, **row["parameters"]) for row in tuning if row["rule_name"] == name
                and row["parameters"][fixed] == selected[fixed]]
        frame = pd.DataFrame(rows).sort_values(axis)
        st.plotly_chart(px.line(frame, x=axis, y=["precision", "recall", "f1"], markers=True,
                                labels={axis: label, "value": "Доля", "variable": "Метрика"},
                                color_discrete_sequence=["#a989ff", "#47bd9e", "#e9a15a"], range_y=[0, 1.05]))
    st.subheader("S06 и S07 · исходные настройки YAML")
    frame = pd.DataFrame(result["evasion_comparison"])
    st.plotly_chart(px.bar(frame, x="scenario", y=["baseline_recall", "additional_recall"], barmode="group",
                          labels={"scenario": "Сценарий", "value": "Recall", "variable": "Правило"},
                          color_discrete_sequence=["#e9a15a", "#a989ff"]))
    comparison_columns = {"scenario": "Сценарий"}
    for field, label in (("tp", "Обнаружено"), ("fn", "Пропущено"), ("fp", "FP"), ("recall", "Recall"),
                         ("precision", "Precision"), ("f1", "F1"), ("mean_latency_seconds", "Задержка, с")):
        for prefix, suffix in (("baseline", "базовое"), ("additional", "дополнительное"), ("delta", "изменение")):
            comparison_columns[f"{prefix}_{field}"] = f"{label} · {suffix}"
    st.dataframe(frame.reindex(columns=comparison_columns).rename(columns=comparison_columns).map(
        lambda value: "N/A" if pd.isna(value) else f"{value:.3g}" if isinstance(value, float) else value
    ), hide_index=True)
    columns = st.columns(3)
    for column, key, label in zip(columns, ("metrics", "experiments", "evasion_comparison"),
                                  ("Метрики CSV", "Прогоны CSV", "S06/S07 CSV")):
        export = pd.DataFrame(result[key]).map(
            lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, dict) else value
        )
        column.download_button(label, export.to_csv(index=False).encode("utf-8-sig"),
                               f"{key}.csv", "text/csv")
    st.download_button("Полный отчёт JSON", json.dumps(result, ensure_ascii=False, indent=2),
                       "summary.json", "application/json")


st.set_page_config(page_title="AuthCorrelator", layout="wide")
page = st.sidebar.radio("Раздел", PAGES, label_visibility="collapsed")
st.sidebar.divider()
st.sidebar.caption("Локальная корреляция · UTC")
st.title("AuthCorrelator")
try:
    rule_set = load_rules(DEFAULT_RULES)
except ERRORS:
    configure_logging().error("Загрузка локальных правил завершилась ошибкой.")
    st.error("Проверьте файлы YAML в каталоге rules.")
    st.stop()

if st.sidebar.button("Демонстрация · 2 часа", type="primary"):
    def demo():
        dataset = synthesize("demo", 42, 600)
        result = analyze(dataset, rule_set, {})
        set_dataset(dataset)
        STATE.pop("overrides", None)
        STATE.analysis = result
        STATE.demo_complete = True
    perform("Генерация, корреляция и оценка", demo)

if dataset := STATE.get("dataset"):
    st.caption(ORIGINS[dataset.split])
st.header(page)
if STATE.pop("demo_complete", False):
    st.success(f"Демонстрация готова · {len(STATE.dataset.events)} событий, {len(STATE.analysis[0])} алертов.")
    if page in ("Датасет", "Правила", "Эксперименты"):
        demo_alerts, demo_metrics = st.tabs(("Алерты", "Метрики"))
        with demo_alerts:
            st.dataframe([alert.to_dict() for alert in STATE.analysis[0]], hide_index=True, height=240)
        with demo_metrics:
            metrics_page()

{"Датасет": dataset_page, "Правила": lambda: rules_page(rule_set),
 "Обнаружения": lambda: detections_page(rule_set), "Метрики": metrics_page,
 "Эксперименты": lambda: experiments_page(rule_set)}[page]()
