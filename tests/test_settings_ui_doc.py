"""docs/settings-ui.md names every label and level word the settings window shows, exactly."""
from pathlib import Path

from siftfetch import settings_model

DOC = Path(__file__).resolve().parents[1] / 'docs' / 'settings-ui.md'


def test_should_name_every_catalogue_label_exactly():
    text = DOC.read_text(encoding='utf-8')
    missing = [row['label'] for row in settings_model.CATALOGUE if row['label'] not in text]
    assert not missing, missing


def test_should_name_every_group_title_exactly():
    text = DOC.read_text(encoding='utf-8')
    missing = [group['title'] for group in settings_model.GROUPS if group['title'] not in text]
    assert not missing, missing


def test_should_show_each_level_wording_the_window_derives():
    text = DOC.read_text(encoding='utf-8')
    examples = [settings_model.derive_level(config)['words'] for config in (
        {}, {'shell_fetch': 'deny'}, {'shell_fetch': 'deny', 'secret_file_mode': 'strict', 'guard_lock': True},
        {'shell_fetch': 'off'}, {'shell_fetch': 'off', 'sightings': 'off'})]
    examples += [words for words in settings_model._LEVELS.values()]
    missing = [words for words in examples if words not in text]
    assert not missing, missing
