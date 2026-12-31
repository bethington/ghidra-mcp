"""Work survives being saved, discarded work is gone, and project tools move what they say."""
from __future__ import annotations

import json
import re
import time

import pytest

from tests.live.case import ANY, assert_changes
from tests.live.harness import PROGRAM
from tests.live.state import ABSENT, capture, diff

DEBUG = "/BenchmarkDebug.exe"

# One edit of each kind that Ghidra stores differently.
EDITS = [
    ("rename_function", {"old_name": "0x100010b6", "new_name": "MeasureStringLength"}),
    ("set_function_prototype", {"function_address": "0x10001203",
                                "prototype": "uint __stdcall f(void *pStatList)"}),
    ("set_variables", {"function": "0x10001000",
                       "variables": json.dumps({"local_8": {"name": "dwCrc", "type": "uint"}})}),
    ("set_comment", {"address": "0x10001000", "type": "plate", "comment": "CRC-16. café"}),
    ("add_function_tag", {"function": "0x10001092", "tags": "math", "tag_comments": {"math": "why"}}),
    ("create_label", {"address": "0x10001017", "name": "loop_top"}),
    ("create_struct", {"name": "LiveNode", "category_path": "/Live",
                       "fields": '[{"name":"dwId","type":"uint"},{"name":"pNext","type":"void *"}]'}),
    ("set_global", {"address": "0x10003004", "name": "g_dwCallCount", "type_name": "uint",
                    "plate_comment": "Counts calls to stat_list_add."}),
    ("set_equate", {"action": "apply", "name": "CRC_POLY", "value": "0x1021",
                    "address": "0x10001062"}),
    ("set_bookmark", {"address": "0x10001092", "category": "Live", "comment": "note"}),
    ("create_memory_block", {"name": "LIVE", "address": "0x20000000", "size": 64}),
    ("set_program_option", {"group": "Program Information", "name": "LiveOption", "value": "x"}),
    ("create_property_map", {"name": "live_map", "type": "string"}),
]


def edit(server) -> None:
    for tool, args in EDITS:
        server.ok(tool, program=PROGRAM, **args)


def test_discarded_edits_are_gone(server):
    before = capture(server, PROGRAM)
    edit(server)
    assert len(diff(before, capture(server, PROGRAM))) > len(EDITS)
    server.reopen(PROGRAM)
    assert_changes(diff(before, capture(server, PROGRAM)), {})


def test_an_edit_reaches_only_the_program_it_names(pristine):
    other = pristine.change_token(DEBUG)
    edit(pristine)
    assert pristine.change_token(DEBUG) == other


def test_merge_documentation_copies_every_edit_and_only_to_the_target(pristine):
    before = capture(pristine, PROGRAM)
    target = "/Merge/Target"
    exported = pristine.ok("export_program", program_name=PROGRAM,
                           output_dir=str(pristine.scratch), output_name="target")["path"]
    pristine.ok("create_folder", path="/Merge")
    pristine.ok("import_program", gzf_path=exported, target_folder="/Merge", target_name="Target")
    edit(pristine)
    source, other = pristine.change_token(), pristine.change_token(DEBUG)
    edited = capture(pristine, PROGRAM)

    pristine.ok("merge_program_documentation", source=PROGRAM, target=target, dry_run=True)
    assert_changes(diff(before, capture(pristine, target)), {})
    pristine.ok("merge_program_documentation", source=PROGRAM, target=target)

    assert_changes(diff(edited, capture(pristine, target)), {
        # Not documentation, so the tool does not list them.
        "option/Program Information/LiveOption": ("x", ABSENT),
        "propertymap/live_map": (ANY, ABSENT),
        "segment/LIVE": (ANY, ABSENT),
        # The tag arrives without its comment.
        "tag/math": ("why", "")})
    assert (pristine.change_token(), pristine.change_token(DEBUG)) == (source, other)
    pristine.ok("close_program", name=target, save=False)


def test_comparing_programs_reads_both(server):
    names = {p["path"] for p in server.ok("compare_programs_documentation", program=PROGRAM)["programs"]}
    assert names == {PROGRAM, DEBUG}


def assert_nothing_but_options_changed(server, before):
    changed = diff(before, capture(server, PROGRAM))
    assert {k: v for k, v in changed.items() if not k.startswith("option/")} == {}


def test_analysis_keeps_what_a_person_named(pristine):
    edit(pristine)
    before = capture(pristine, PROGRAM)
    pristine.ok("run_analysis", program=PROGRAM)
    assert_nothing_but_options_changed(pristine, before)


def rebased(value):
    """The same state with each address in the program 0x01000000 higher."""
    def move(match):
        address = int(match[0], 16)
        in_program = address >> 16 in (0x1000, 0xffdf)        # the image, and its TEB block
        return f"{(address + 0x01000000) % 2**32:08x}" if in_program else match[0]
    return json.loads(re.sub(r"(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])", move, json.dumps(value)))


def test_moving_the_image_base_moves_every_address_and_nothing_else(pristine):
    def state():
        read = capture(pristine, PROGRAM)
        read.pop("option/Program Information/Analysis Times.Times")     # a duration
        return read

    before = state()
    pristine.ok("set_image_base", program=PROGRAM, address="0x11000000")
    assert pristine.ok("get_metadata", program=PROGRAM)["base_address"] == "11000000"
    expected = {rebased(key): rebased(value) for key, value in before.items()}
    assert_changes(diff(expected, state()), {
        # These hold absolute addresses, and the file has no relocations to adjust them by.
        "fn/110010d5/disassembly": ANY,
        "fn/110011c5/disassembly": ANY,
        "fn/1100128a/disassembly": ANY,
        "fn/110012f5/disassembly": ANY,
        # Its string is no longer at the address it returns.
        "fn/110012f5/signature": ("char * __stdcall benchmark_describe(void)",
                                  "undefined4 __stdcall benchmark_describe(void)")})
    pristine.ok("set_image_base", program=PROGRAM, address="0x10000000")
    assert_changes(diff(before, state()), {})


def test_values_written_are_read_back(pristine):
    """State keys record that an enum or a property changed, not the values in it."""
    pristine.ok("create_enum", program=PROGRAM, name="LiveKind",
                values=json.dumps({"KIND_A": 0, "KIND_B": 7}))
    enum = pristine.ok("get_enum_values", program=PROGRAM, enum_name="LiveKind")
    assert {v["name"]: v["value"] for v in enum["values"]} == {"KIND_A": 0, "KIND_B": 7}
    pristine.ok("create_property_map", program=PROGRAM, name="live_map", type="string")
    pristine.ok("set_property", program=PROGRAM, map="live_map", address="0x10001000", value="café")
    read = pristine.ok("get_property", program=PROGRAM, map="live_map", address="0x10001000")
    assert read["value"] == "café"


def test_a_decompile_tree_is_written_and_removed(pristine):
    root = pristine.scratch / "tree"
    tree = pristine.ok("decompile_tree_create", program=PROGRAM, root=str(root))["tree_id"]
    pristine.ok("decompile_tree_configure", tree=tree, throttle_percent=50)
    pristine.ok("decompile_tree_pin_module", program=PROGRAM, function="calc_crc16", module="crc")
    pristine.ok("decompile_tree_run", tree=tree, action="start")
    deadline = time.monotonic() + 60
    while (status := pristine.ok("decompile_tree_status", tree=tree))["phase"] != "complete":
        assert time.monotonic() < deadline, status
        time.sleep(0.2)
    assert (status["functions_done"], status["functions_failed"]) == (12, 0)
    sources = "".join(f.read_text(encoding="utf-8") for f in root.rglob("*.c"))
    assert "calc_crc16" in sources and "0x1021" in sources, sources[:3000]
    pristine.ok("decompile_tree_delete", tree=tree, delete_files=True)
    assert not list(root.rglob("*.c"))


@pytest.mark.parametrize("tool, args", [
    ("server_connect", {}), ("server_repositories", {}), ("server_admin_users", {}),
    ("server_version_history", {"path": PROGRAM}),
    ("server_version_control_checkout", {"path": PROGRAM}),
    ("checkin_program", {"path": PROGRAM}),
    ("archive_ingest_program", {"program": PROGRAM}),
])
def test_shared_server_tools_refuse_plainly_without_one(server, tool, args):
    result = server.call(tool, **args)
    assert result.is_error and "Exception" not in result.text, result.text[:400]


# ---- The tests below save, so they come after every test that needs the original program.

def test_saved_edits_survive_close_and_reopen(server):
    edit(server)
    edited = capture(server, PROGRAM)
    server.ok("save_program", program=PROGRAM)
    server.reopen(PROGRAM)
    assert_changes(diff(edited, capture(server, PROGRAM)), {})


def test_reanalysis_keeps_what_a_person_named(server):
    """Here and not above because reanalyze, unlike run_analysis, also saves the program."""
    before = capture(server, PROGRAM)
    assert before["fn/100010b6/name"] == "MeasureStringLength"
    server.ok("reanalyze", program=PROGRAM)
    assert_nothing_but_options_changed(server, before)


def test_an_exported_program_comes_back_the_same(server):
    original = capture(server, PROGRAM)
    exported = server.ok("export_program", program_name=PROGRAM, output_dir=str(server.scratch),
                         output_name="exported")["path"]
    server.ok("create_folder", path="/Copies")
    server.ok("import_program", gzf_path=exported, target_folder="/Copies", target_name="Copy")
    assert_changes(diff(original, capture(server, "/Copies/Copy")), {})
    server.ok("close_program", name="/Copies/Copy", save=False)


def test_files_and_folders_move_and_delete(server):
    def files(folder):
        listed = server.ok("list_project_files", folder=folder)
        return sorted(f["name"] for f in listed["files"]), sorted(listed["folders"])

    source = server.scratch / "second.dll"
    source.write_bytes(server.binary.read_bytes())
    server.ok("create_folder", path="/From")
    server.ok("create_folder", path="/To")
    server.ok("import_file", file_path=str(source), project_folder="/From", auto_analyze=False)
    server.ok("close_program", name="/From/second.dll")
    server.ok("move_folder", sourcePath="/From", destPath="/To")
    assert files("/To") == ([], ["From"])
    server.ok("move_file", filePath="/To/From/second.dll", destFolder="/To")
    assert files("/To") == (["second.dll"], ["From"])
    assert server.ok("delete_file", filePath="/To/second.dll")["deleted"] is True
    assert files("/To") == ([], ["From"])
    assert {"Benchmark.dll", "BenchmarkDebug.exe"} <= set(files("/")[0])


def test_a_project_is_archived_restored_and_deleted(server):
    """Last in the file: it closes the project the other tests use."""
    edited = capture(server, PROGRAM)
    server.ok("save_all_programs")
    archive = server.ok("archive_project", output_dir=str(server.scratch), output_name="kept")["path"]
    restored = server.scratch / "restored"
    restored.mkdir()
    server.ok("close_project")
    assert server.ok("list_open_programs")["programs"] == []

    server.ok("restore_project", gar_path=archive, parent_dir=str(restored), project_name="back")
    server.ok("open_project", path=str(restored / "back.gpr"))
    server.ok("open_program", path=PROGRAM)
    assert_changes(diff(edited, capture(server, PROGRAM)), {})

    server.ok("close_project")
    server.ok("create_project", parentDir=str(server.scratch), name="spare")
    assert server.ok("get_project_info")["project_name"] == "spare"
    server.ok("close_project")
    server.ok("delete_project", projectPath=str(server.scratch / "spare"))
    left = {p["name"] for p in server.ok("list_projects", searchDir=str(server.scratch))["projects"]}
    assert "spare" not in left and "headless_tests" in left
