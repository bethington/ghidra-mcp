"""Every read tool: a real answer with known facts in it, and no change to any program."""
from __future__ import annotations

import pytest

from tests.live.case import Read, case_id, dig
from tests.live.harness import PROGRAM

DEBUG = "/BenchmarkDebug.exe"
CRC, GCD = "0x10001000", "0x10001092"
CRC_CALL = "0x100012a9"

READS = [
    # functions
    Read("find_functions", {"name_pattern": "compute"}, {"total": 2}, ("compute_gcd", "compute_str_len")),
    Read("get_functions", {"function": "calc_crc16", "fields": "signature,decompiled_code"},
         {"name": "calc_crc16", "address": "10001000",
          "signature": "uint __cdecl calc_crc16(int param_1, uint param_2)"}, ("0x1021", "0xffff")),
    Read("get_functions", {"functions": "calc_crc16,compute_gcd", "fields": "signature"},
         text=("calc_crc16", "compute_gcd"), name="bulk"),
    Read("get_function_count", {}, {"function_count": 18}),
    Read("disassemble_function", {"address": GCD}, {"resolved_function.name": "compute_gcd"}, ("RET",)),
    Read("force_decompile", {"function": CRC}, text=("calc_crc16", "0x1021")),
    Read("get_function_pcode", {"function": CRC}, text=("INT_XOR",)),
    Read("get_function_hash", {"function": "calc_crc16"}, {"instruction_count": 35}),
    Read("get_function_documentation", {"function": "calc_crc16"},
         {"function_name": "calc_crc16", "return_type": "uint", "calling_convention": "__cdecl"}),
    Read("get_function_call_graph", {"function": "benchmark_self_test"}, text=("calc_crc16", "compute_gcd")),
    Read("get_full_call_graph", {}, text=("benchmark_self_test@1000128a", "calc_crc16@10001000")),
    Read("analyze_call_graph", {"start_function": "benchmark_self_test", "end_function": "calc_crc16"},
         {"total_functions": 12}),
    Read("get_variable_instances", {"function_address": CRC, "variable_name": "local_8"},
         {"splittable": True, "storage": "Stack[-0x8]:4"}),
    Read("get_call_site_prototype", {"call_address": CRC_CALL},
         {"caller": "benchmark_self_test", "has_override": False}),
    Read("get_stack_depth_change", {"address": CRC}, {"has_override": False}),
    Read("validate_function_prototype", {"function": "calc_crc16", "prototype": "int f(int a)",
                                         "calling_convention": "__cdecl"}, {"valid": True}),
    Read("list_calling_conventions", {}, text=("__cdecl", "__stdcall", "__thiscall")),
    Read("list_function_tags", {}, {"total": 0}),
    Read("find_next_undefined_function", {"criteria": "", "pattern": "", "direction": "ascending"},
         {"found": False}),
    Read("find_code_gaps", {"limit": 5}, {"gaps.0.start": "1000108e", "gaps.0.size": 4}),
    Read("can_rename_at_address", {"address": CRC}, text=("function",)),
    # analysis
    Read("analyze_control_flow", {"function_name": "calc_crc16"}, text=("calc_crc16",)),
    Read("analyze_dataflow", {"address": "0x10001010"},
         {"function.name": "calc_crc16", "chain.0.op": "COPY", "chain.0.inputs": ["const:0x0"]}),
    Read("analyze_for_documentation", {"function": CRC}, text=("calc_crc16", "0x1021")),
    Read("analyze_function_complete", {"function": CRC}, text=("calc_crc16", "0x1021")),
    Read("analyze_function_completeness", {"function": CRC}, text=("calc_crc16",)),
    Read("analyze_global_completeness", {"address": "0x10003004"}, text=("10003004",)),
    Read("audit_global", {"address": "0x10003004"}, {"name": "DAT_10003004", "type": "undefined4"}),
    Read("audit_globals_in_function", {"function": "stat_list_add"}, text=("stat_list_add",)),
    Read("analyze_api_call_chains", {}, text=("Benchmark.dll",)),
    Read("detect_malware_behaviors", {}, text=("Benchmark.dll",)),
    Read("find_anti_analysis_techniques", {}, text=("Benchmark.dll",)),
    Read("extract_iocs_with_context", {}, text=("Benchmark.dll",)),
    Read("batch_string_anchor_report", {"pattern": ".c"}, {"total_anchors": 0}),
    Read("find_undocumented_by_string", {"address": "0x10002000"}, {"total_referencing_functions": 1}),
    Read("partition_program", {}, {"eligible_functions": 12, "assigned_functions": 12}),
    Read("list_analyzers", {}, text=("ASCII Strings", "Decompiler Parameter ID")),
    Read("analysis_status", {}, {"analyzed": True, "function_count": 18}),
    # Both used to be refused without the argument their descriptions call optional.
    Read("analysis_status", {}, text=("Benchmark.dll", "BenchmarkDebug.exe"), program=False, name="all"),
    Read("list_properties", {}, {"count": 0}),
    # comparison
    Read("diff_functions", {"address_a": CRC, "address_b": "0x00401092", "program_a": PROGRAM,
                            "program_b": DEBUG},
         {"function_a.name": "calc_crc16", "function_b.name": "compute_gcd"}, program=False),
    Read("find_similar_functions", {"target_function": "calc_crc16"}, {"target_metrics.basic_blocks": 10}),
    Read("find_similar_functions_fuzzy", {"function": CRC, "source_program": PROGRAM,
                                          "target_program": DEBUG}, text=("calc_crc16",), program=False),
    Read("bulk_fuzzy_match", {"source_program": PROGRAM, "target_program": DEBUG, "filter": ""},
         {"total_source_functions": 11, "matches.0.source_name": "calc_crc16",
          "matches.0.target_name": "calc_crc16"}, program=False),
    # listing, memory, symbols
    Read("get_metadata", {}, {"program_name": "Benchmark.dll", "base_address": "10000000",
                              "function_count": 18}),
    Read("get_language_metadata", {}, {"language_id": "x86:LE:32:default", "size": 32}),
    Read("get_address_spaces", {}, text=("ram",)),
    Read("get_entry_points", {}, text=("10001303", "calc_crc16")),
    Read("list_program_items", {"kind": "segments"}, text=(".text", ".rdata", ".data")),
    Read("list_globals", {}, {"total": 86}, ("ClientId @ ffdff020",)),
    Read("list_shadowed_globals", {}, text=("Benchmark.dll",)),
    Read("list_data_items_by_xrefs", {"filter": "10003004"}, text=("10003004",)),
    Read("list_strings", {}, text=("CCITT polynomial",)),
    Read("search_strings", {"search_term": "CCITT"}, {"matches.0.address": "10002164"}),
    Read("list_bookmarks", {}, text=("IMAGE_DIRECTORY_ENTRY_EXPORT",)),
    Read("list_class_members", {"class_name": "NoSuchClass"}, {"count": 0}),
    Read("get_comment", {"address": CRC}, {"pre": "0x1000  4  calc_crc16", "plate": None}),
    Read("get_external_location", {"address": "0x10002d18"}, {"address": "10002d18"}),
    Read("read_memory", {"address": CRC, "length": 3}, text=("55",)),
    Read("inspect_memory_content", {"address": "0x10002164", "length": 32}, text=("crc16",)),
    Read("search_byte_patterns", {"pattern": "C9 C3"}, text=("1000108c",)),
    Read("search_instructions", {"mnemonic": "RET"}, {"matches.0.address.address": "1000108d", "match_count": 12}),
    Read("get_xrefs_to", {"address": CRC}, text=("100012a9",)),
    Read("get_xrefs_from", {"address": CRC_CALL}, text=("10001000",)),
    Read("get_assembly_context", {"xref_sources": CRC_CALL}, text=("CALL 0x10001000",)),
    Read("get_program_options", {"group": "Program Information"}, text=("Created With Ghidra Version",)),
    Read("get_change_token", {}, text=("modification_number",)),
    # data types
    Read("find_data_types", {"pattern": "CLIENT_ID"}, {"total": 1, "data_types.0.path": "/CLIENT_ID"}),
    Read("get_struct_layout", {"struct_name": "CLIENT_ID"}, {"size": 8, "fields.1.name": "UniqueThread"}),
    Read("get_type_size", {"type_name": "CLIENT_ID"}, {"size": 8}),
    Read("get_valid_data_types", {"category": ""}, text=("uint", "LPCSTR")),
    Read("validate_data_type", {"address": "0x10003004", "type_name": "uint"}, text=("uint",)),
    Read("find_type_users", {"type_name": "CLIENT_ID"}, {"type_path": "/CLIENT_ID"}),
    Read("analyze_data_region", {"address": "0x10003000"}, {"end_address": "10003003"}),
    Read("detect_array_bounds", {"address": "0x10003000"}, {"address": "10003000"}),
    Read("suggest_field_names", {"struct_address": "0x10000000"}, {"struct_name": "IMAGE_DOS_HEADER"}),
    Read("get_field_access_context", {"struct_address": "0x10000000"}, {"field_offset": 0}),
    Read("analyze_struct_field_usage", {"address": "0x10000000"}, {"struct_name": "IMAGE_DOS_HEADER"}),
    # emulation
    Read("emulate_function", {"function": "compute_gcd", "registers": "{}", "memory": "[]"},
         {"stop_reason": "return", "registers.EAX": "0x0"}),
    Read("emulate_hash_batch", {"hash_function_address": "0x100010b6", "string_register": "ECX",
                                "target_hash": "3", "candidates": '["abc"]'}, {"tested": 1}),
    # server and project
    Read("check_connection", {}, {"server_kind": "headless"}, program=False),
    Read("mcp_health", {}, {"status": "ok", "server_kind": "headless"}, program=False),
    Read("mcp_schema", {}, text=('"path":"/get_functions"',), program=False),
    Read("list_open_programs", {}, text=("Benchmark.dll", "BenchmarkDebug.exe"), program=False),
    Read("list_project_files", {"folder": "/"}, {"files.0.name": "Benchmark.dll"}, program=False),
    Read("get_project_info", {}, {"project_name": "headless_tests", "file_count": 2}, program=False),
    Read("list_projects", {}, {"count": 0}, program=False),
    Read("server_status", {}, {"connected": False}, program=False),
    Read("server_checkouts", {}, {"count": 0}, program=False),
    Read("decompile_tree_status", {}, {"tree_count": 0}, program=False),
    Read("list_scripts", {}, text=("Script",), program=False),
    Read("convert_number", {"text": "255"}, {"hexadecimal": "0xFF"}, program=False),
]


@pytest.mark.parametrize("case", READS, ids=case_id)
def test_a_read_answers_with_known_facts_and_changes_nothing(server, case):
    before = [server.change_token(p) for p in (PROGRAM, DEBUG)]

    result = server.call(case.tool, **({"program": PROGRAM} if case.program else {}), **case.args)

    assert not result.is_error, result.text[:600]
    body = result.json()
    for path, value in case.has.items():
        assert dig(body, path) == value, f"{path} in {result.text[:600]}"
    for fact in case.text:
        assert fact in result.text, f"{fact!r} is not in {result.text[:600]}"
    assert [server.change_token(p) for p in (PROGRAM, DEBUG)] == before, "a read changed a program"


def test_every_read_case_states_a_fact():
    assert [case_id(c) for c in READS if not c.has and not c.text] == []


# (tool, arguments, words the refusal must contain)
REFUSALS = [
    ("rename_function", {"old_name": "no_such_function", "new_name": "X"}, "no_such_function"),
    ("set_function_prototype", {"function_address": CRC, "prototype": "not a prototype"}, ""),
    ("set_variable_type", {"function_address": CRC, "variable_name": "param_1",
                           "new_type": "NoSuchType"}, "NoSuchType"),
    ("set_global", {"address": "0x10003004", "name": "g_dwProbe", "type_name": "NoSuchType",
                    "plate_comment": ""}, "NoSuchType"),
    ("apply_data_type", {"address": "0x10003004", "type_name": "NoSuchType"}, "NoSuchType"),
    ("create_struct", {"name": "Bad", "fields": '[{"name":"a","type":"NoSuchType"}]'}, "NoSuchType"),
    ("remove_struct_field", {"struct_name": "NoSuchStruct", "field_name": "x"}, "NoSuchStruct"),
    ("delete_data_type", {"type_name": "NoSuchType"}, "NoSuchType"),
    ("delete_function", {"function": "0x10003000"}, ""),
    ("rename_function", {"old_name": CRC, "new_name": "X", "nw_name": "Y"}, "nw_name"),
]


@pytest.mark.parametrize("tool, args, words", REFUSALS, ids=lambda v: v if isinstance(v, str) else "")
def test_a_refused_write_changes_nothing(pristine, tool, args, words):
    from tests.live.case import assert_changes
    from tests.live.state import capture, diff
    before = capture(pristine, PROGRAM)

    result = pristine.call(tool, program=PROGRAM, **args)

    assert result.is_error, f"accepted: {result.text[:400]}"
    assert words in result.text
    assert_changes(diff(before, capture(pristine, PROGRAM)), {})


def test_an_ambiguous_program_is_refused_rather_than_guessed(server):
    before = [server.change_token(p) for p in (PROGRAM, DEBUG)]
    result = server.call("set_comment", address=CRC, type="eol", comment="whose?")
    assert result.is_error and "Multiple programs open" in result.text
    assert [server.change_token(p) for p in (PROGRAM, DEBUG)] == before


@pytest.mark.parametrize("tool, args", [
    ("run_script_inline", {"code": 'println("x");'}),
    ("run_ghidra_script", {"script_name": "Any.java"}),
])
def test_scripts_are_refused_unless_the_server_allows_them(server, tool, args):
    result = server.call(tool, program=PROGRAM, **args)
    assert result.is_error and "GHIDRA_MCP_ALLOW_SCRIPTS" in result.text, result.text[:400]
