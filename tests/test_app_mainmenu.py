from ragger.navigator import NavInsID


def test_app_mainmenu(device, navigator, test_name, default_screenshot_path):
    """Check that the debug switch is present and disabled by default."""
    if device.is_nano:
        navigator.navigate_until_text(NavInsID.RIGHT_CLICK, [NavInsID.BOTH_CLICK],
                                      text="App settings", screen_change_before_first_instruction=False)
        move = NavInsID.RIGHT_CLICK
    else:
        navigator.navigate([NavInsID.USE_CASE_HOME_SETTINGS], screen_change_before_first_instruction=False)
        move = NavInsID.USE_CASE_SETTINGS_NEXT
    navigator.navigate_until_text_and_compare(
        move, [], text="Debug contracts", path=default_screenshot_path, test_case_name=test_name,
        screen_change_before_first_instruction=False,
    )
