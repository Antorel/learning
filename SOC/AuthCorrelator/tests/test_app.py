import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from authcorrelator.ui import analyze, import_uploads

APP = Path(__file__).resolve().parents[1] / "app.py"
APP_TIMEOUT_SECONDS = 30


def button(app, label):
    return next(item for item in app.button if item.label == label)


class AppTests(unittest.TestCase):
    def test_imported_journals_are_unlabelled(self):
        data = (APP.parent / "tests/fixtures/windows_security.jsonl").read_bytes()
        dataset, report = import_uploads([BytesIO(data), BytesIO(b"invalid json\n")], [])
        self.assertEqual(dataset.split, "real")
        self.assertGreater(report["invalid"], 0)
        self.assertGreater(report["imported"], 0)
        app = AppTest.from_file(str(APP), default_timeout=APP_TIMEOUT_SECONDS).run()
        app.session_state["dataset"] = dataset
        app.radio[0].set_value("Обнаружения").run()
        button(app, "Запустить корреляцию").click().run()
        app.radio[0].set_value("Метрики").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.dataframe[0].value["Precision"].unique().tolist(), ["N/A"])
    def test_demo_and_navigation_do_not_recompute(self):
        with patch("authcorrelator.ui.analyze", wraps=analyze) as run:
            app = AppTest.from_file(str(APP), default_timeout=APP_TIMEOUT_SECONDS).run()
            self.assertFalse(app.exception)
            button(app, "Демонстрация · 2 часа").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.session_state.dataset.hours, 2)
            self.assertEqual(len(app.session_state.dataset.episodes), 21)
            self.assertGreater(len(app.session_state.analysis[0]), 0)
            self.assertTrue(app.get("plotly_chart"))
            app.radio[0].set_value("Обнаружения").run()
            app.multiselect[0].set_value([app.multiselect[0].options[0]]).run()
            self.assertFalse(app.exception)
            self.assertEqual(run.call_count, 1)
            button(app, "Запустить корреляцию").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(run.call_count, 2)

    def test_rule_changes_and_dataset_replacement_clear_results(self):
        app = AppTest.from_file(str(APP), default_timeout=APP_TIMEOUT_SECONDS).run()
        button(app, "Демонстрация · 2 часа").click().run()
        app.radio[0].set_value("Правила").run()
        app.selectbox[0].select("Успешный вход с нового источника").run()
        app.number_input[0].set_value(7200)
        button(app, "Применить параметры").click().run()
        self.assertTrue(app.error)
        self.assertIn("analysis", app.session_state)
        app.number_input[0].set_value(420)
        button(app, "Применить параметры").click().run()
        self.assertNotIn("analysis", app.session_state)
        app.radio[0].set_value("Обнаружения").run()
        button(app, "Запустить корреляцию").click().run()
        self.assertIn("analysis", app.session_state)
        app.radio[0].set_value("Датасет").run()
        app.number_input[0].set_value(55)
        button(app, "Сгенерировать").click().run()
        self.assertEqual(app.session_state.dataset.seed, 55)
        self.assertNotIn("analysis", app.session_state)
        self.assertFalse(app.exception)

    def test_research_results_are_distinct_from_current_analysis(self):
        if not (APP.parent / "reports/summary.json").exists():
            self.skipTest("Сохранённый исследовательский отчёт отсутствует.")
        app = AppTest.from_file(str(APP), default_timeout=APP_TIMEOUT_SECONDS).run()
        app.radio[0].set_value("Эксперименты").run()
        button(app, "Загрузить сохранённый tuning/test").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(len(app.get("plotly_chart")), 3)
        self.assertNotIn("analysis", app.session_state)
        app.radio[0].set_value("Метрики").run()
        self.assertFalse(app.exception)
        self.assertIn("Полный test", app.selectbox[0].value)
        self.assertTrue(app.warning)
