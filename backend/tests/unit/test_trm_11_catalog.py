"""TRM-11: recognising a remote-access tool from what an endpoint log says about it."""

import pytest

from trustgrid.exposure.remote_catalog import TOOLS, find_by_image, find_by_product, image_name


@pytest.mark.parametrize(
    ("image", "key"),
    [
        ("C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", "anydesk"),
        ("c:\\users\\x\\downloads\\ANYDESK.EXE", "anydesk"),
        ("C:/Tools/AnyDesk.exe", "anydesk"),
        ('"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe"', "teamviewer"),
        ("\\\\?\\C:\\x\\rustdesk.exe", "rustdesk"),
        ("C:\\x\\anydesk.exe. ", "anydesk"),  # Windows ignores dots and spaces at the end
        ("/opt/anydesk/anydesk", "anydesk"),
        ("/Applications/TeamViewer.app/Contents/MacOS/TeamViewer", "teamviewer"),
        ("ScreenConnect.ClientService.exe", "screenconnect"),
        ("C:\\Temp\\\uff21nyDesk.exe", "anydesk"),  # a full-width letter
    ],
)
def test_trm_11_a_program_is_recognised_whatever_its_folder_or_case(image: str, key: str) -> None:
    found = find_by_image(image)
    assert found is not None
    assert found.key == key


@pytest.mark.parametrize(
    "image",
    [
        "C:\\AnyDesk\\notepad.exe",  # only the folder has the name
        "C:\\Tools\\anydesk.exe\\cmd.exe",
        "C:\\x\\notanydesk.exe",
        "C:\\x\\anydesk.exe.txt",
        "C:\\x\\anydesk-manual.pdf",
        "C:\\Windows\\System32\\svchost.exe",
        "C:\\Windows\\System32\\mstsc.exe",
        "",
        "\\",
        "..",
    ],
)
def test_trm_11_other_programs_are_not_mistaken_for_a_tool(image: str) -> None:
    assert find_by_image(image) is None


@pytest.mark.parametrize(
    ("product", "key"),
    [
        ("AnyDesk", "anydesk"),
        ("  anydesk  8.0.9 ", "anydesk"),
        ("TeamViewer 15 Host", "teamviewer"),
        ("TeamViewer\u00ae", "teamviewer"),
        ("ScreenConnect Client (a1b2c3d4e5f60718)", "screenconnect"),
        ("Splashtop Streamer", "splashtop"),
        ("AteraAgent", "atera"),
        ("NinjaRMMAgent", "ninjaone"),
        ("Chrome Remote Desktop Host", "chrome-remote-desktop"),
    ],
)
def test_trm_11_an_installed_product_is_recognised(product: str, key: str) -> None:
    found = find_by_product(product)
    assert found is not None
    assert found.key == key


@pytest.mark.parametrize(
    "product",
    [
        "Meeting add-in for TeamViewer",
        "AnyDeskless Office",
        "Microsoft Teams",
        "Parsecond",
        "",
        "15",
    ],
)
def test_trm_11_a_product_that_only_mentions_a_tool_is_not_it(product: str) -> None:
    assert find_by_product(product) is None


def test_trm_11_the_catalog_has_no_clashes() -> None:
    keys = [t.key for t in TOOLS]
    assert len(set(keys)) == len(keys) >= 30
    programs = [p for t in TOOLS for p in t.programs]
    assert len(set(programs)) == len(programs)
    names = [p for t in TOOLS for p in t.products]
    assert len(set(names)) == len(names)
    for tool in TOOLS:
        assert tool.vendor
        assert tool.programs
        for program in tool.programs:
            assert program == program.lower() == image_name(program)
            assert find_by_image(program) is tool
        for product in tool.products:
            assert find_by_product(product.upper()) is tool
