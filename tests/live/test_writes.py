"""Every program-editing tool: it changes what it says, and nothing else.

Each case runs against a freshly opened program, first as a rehearsal (``dry_run``), which
must leave the program as it was, then for real, and then the whole readable state is
compared with the state before. See case.py.
"""
from __future__ import annotations

import json

import pytest

from tests.live.case import ANY, Write, case_id, check_write
from tests.live.state import ABSENT

CRC, GCD, STRLEN = "0x10001000", "0x10001092", "0x100010b6"
CRC_CALL = "0x100012a9"         # the call to calc_crc16 in benchmark_self_test
TO_STRING = "To 10002000 to data s_GhidraMCP_benchmark_fixture_10002000 [DATA]"
NODE = [{"name": "dwId", "type": "uint"}, {"name": "pNext", "type": "void *"}]
MAKE_NODE = ("create_struct", {"name": "LiveNode", "fields": json.dumps(NODE),
                               "category_path": "/Live"})
MAKE_OWNER = ("create_struct", {
    "name": "LiveOwner", "category_path": "/Live",
    "fields": json.dumps([{"name": "node", "type": "LiveNode"}, {"name": "dwCount", "type": "uint"}])})
MAKE_BLOCK = ("create_memory_block", {"name": "LIVE", "address": "0x20000000", "size": 64,
                                      "read": True, "write": True})
TAG = ("add_function_tag", {"function": GCD, "tags": "live_tag"})
MAKE_MAP = ("create_property_map", {"name": "live_map", "type": "string"})


def field(offset, size, type_, name):
    return {"offset": offset, "size": size, "type": type_, "name": name}


NODE_LAYOUT = [field(0, 4, "uint", "dwId"), field(4, 4, "void *", "pNext")]
OWNER_LAYOUT = [field(0, 8, "LiveNode", "node"), field(8, 4, "uint", "dwCount")]

FUNCTIONS = [
    Write("rename_function", {"old_name": STRLEN, "new_name": "MeasureStringLength"}, {
        "fn/100010b6/name": ("compute_str_len", "MeasureStringLength"),
        "fn/100010b6/signature": ("int __cdecl compute_str_len(char * param_1)",
                                  "int __cdecl MeasureStringLength(char * param_1)"),
        "exports/100010b6/compute_str_len": (True, ABSENT),
        "exports/100010b6/MeasureStringLength": (ABSENT, True),
        "fn/1000128a/callees": ANY}),
    Write("set_function_prototype", {
        "function_address": "0x10001203",
        "prototype": "uint __cdecl get_stat_list_flags(void *pStatList)"}, {
        "fn/10001203/signature": ("uint __cdecl get_stat_list_flags(int param_1)",
                                  "uint __cdecl get_stat_list_flags(void * pStatList)"),
        "fn/10001203/var/Stack[0x4]:4": ("int param_1", "void * pStatList"),
        "type//void *": (ABSENT, "pointer[4]")}),
    Write("set_function_calling_convention", {
        "function_address": "0x10001227", "calling_convention": "__stdcall"}, {
        "fn/10001227/signature": ("uint __cdecl get_stat_list_layer(int param_1)",
                                  "uint __stdcall get_stat_list_layer(int param_1)")}),
    Write("set_function_no_return", {"function_address": "0x1000126c", "no_return": True}, {
        "fn/1000126c/signature": (
            "undefined4 __cdecl get_stat_list_prev_link(int param_1)",
            "noreturn undefined4 __cdecl get_stat_list_prev_link(int param_1)")}),
    Write("set_function_this_type", {"function_address": "0x1000124e", "this_type": "CLIENT_ID *"},
          {"fn/1000124e/*": ANY},
          setup=(("set_function_calling_convention", {
              "function_address": "0x1000124e", "calling_convention": "__thiscall"}),)),
    Write("rename_variables", {"function": CRC, "variable_renames": {"param_1": "nData"}}, {
        "fn/10001000/signature": ("uint __cdecl calc_crc16(int param_1, uint param_2)",
                                  "uint __cdecl calc_crc16(int nData, uint param_2)"),
        "fn/10001000/var/Stack[0x4]:4": ("int param_1", "int nData")}),
    Write("set_variable_type", {
        "function_address": CRC, "variable_name": "param_2", "new_type": "int"}, {
        "fn/10001000/signature": ("uint __cdecl calc_crc16(int param_1, uint param_2)",
                                  "uint __cdecl calc_crc16(int param_1, int param_2)"),
        "fn/10001000/var/Stack[0x8]:4": ("uint param_2", "int param_2")}),
    Write("set_variables", {
        "function": CRC, "variables": json.dumps({"local_8": {"name": "dwCrc", "type": "uint"}})}, {
        "fn/10001000/var/Stack[-0x8]:4": ("undefined4 local_8", "uint dwCrc")}),
    Write("set_variable_storage", {
        "function": "0x10001227", "variable_name": "param_1", "storage": "ECX:4"}, {
        "fn/10001227/var/Stack[0x4]:4": ("int param_1", ABSENT),
        "fn/10001227/var/ECX:4": (ABSENT, "int param_1")}),
    Write("split_variable", {
        "function_address": CRC, "variable_name": "local_8", "new_name": "dwSplit",
        "merge_group": 1}, {"fn/10001000/*": ANY}),
    Write("adjust_pointer_offset", {
        "function_address": CRC, "variable_name": "param_1", "base_type": "CLIENT_ID",
        "component_offset": "4"}, {"type//*": ANY, "fn/10001000/*": ANY},
        setup=(("set_variable_type", {"function_address": CRC, "variable_name": "param_1",
                                      "new_type": "CLIENT_ID *"}),)),
    Write("batch_rename_function_components", {
        "function": GCD, "function_name": "ComputeGcd", "parameter_renames": {"param_1": "dwFirst"}}, {
        "fn/10001092/name": ("compute_gcd", "ComputeGcd"),
        "fn/10001092/signature": (
            "undefined __cdecl compute_gcd(uint param_1, uint param_2)",
            "undefined __cdecl ComputeGcd(uint dwFirst, uint param_2)"),
        "fn/10001092/var/Stack[0x4]:4": ("uint param_1", "uint dwFirst"),
        "exports/10001092/compute_gcd": (True, ABSENT),
        "exports/10001092/ComputeGcd": (ABSENT, True),
        "fn/1000128a/callees": ANY}),
    Write("apply_documentation", {
        "address": GCD, "name": "ComputeGcd", "plate_comment": "Greatest common divisor.",
        "tags": "math"}, {
        "fn/10001092/name": ("compute_gcd", "ComputeGcd"),
        "fn/10001092/signature": ANY,
        "fn/10001092/tags": ([], ["math"]),
        "fn/10001092/comment/10001092/plate": (ABSENT, "Greatest common divisor."),
        "tag/math": (ABSENT, ""),
        "exports/10001092/compute_gcd": (True, ABSENT),
        "exports/10001092/ComputeGcd": (ABSENT, True),
        "fn/1000128a/callees": ANY}),
    Write("add_function_tag", {"function": GCD, "tags": "live_tag"}, {
        "fn/10001092/tags": ([], ["live_tag"]), "tag/live_tag": (ABSENT, "")}),
    Write("add_function_tag", {
        "function": GCD, "tags": "live_tag", "tag_comments": {"live_tag": "why"}}, {
        "fn/10001092/tags": ([], ["live_tag"]), "tag/live_tag": (ABSENT, "why")},
        name="with_comment"),
    Write("remove_function_tag", {"function": GCD, "tags": "live_tag"}, {
        "fn/10001092/tags": (["live_tag"], [])}, setup=(TAG,)),
    Write("set_function_tag_comment", {"name": "live_tag", "comment": "why"}, {
        "tag/live_tag": ("", "why")}, setup=(TAG,)),
    Write("delete_function_tag", {"name": "live_tag"}, {
        "fn/10001092/tags": (["live_tag"], []), "tag/live_tag": ("", ABSENT)}, setup=(TAG,)),
    Write("delete_function", {"function": "0x100012f5"}, {"fn/100012f5/*": ANY}),
    Write("create_function", {"address": "0x100012f5", "name": "DescribeBenchmark"}, {
        "fn/100012f5/*": ANY,
        "exports/100012f5/benchmark_describe": (True, ABSENT),
        "exports/100012f5/DescribeBenchmark": (ABSENT, True)},
        setup=(("delete_function", {"function": "0x100012f5"}),)),
    Write("set_call_site_prototype", {
        "call_address": CRC_CALL, "prototype": "uint crc(int a, uint b)"}, {
        "fn/1000128a/*": ANY, "type//*": ANY}),
    Write("set_stack_depth_change", {"address": "0x10001003", "stack_depth_change": -12}, {
        "propertymap/StackDepthChange": ANY}),
    Write("remove_stack_depth_change", {"address": "0x10001003"}, {
        "propertymap/StackDepthChange": ANY},
        setup=(("set_stack_depth_change", {"address": "0x10001003", "stack_depth_change": -12}),)),
    Write("clear_instruction_flow_override", {"address": CRC_CALL}, {}),
    Write("clear_flow_and_repair", {"start_address": "0x100012f5"}, {}),
]

COMMENTS_AND_LABELS = [
    Write("set_comment", {"address": CRC, "type": "eol", "comment": "live eol"}, {
        "fn/10001000/comment/10001000/eol": (ABSENT, "live eol")}),
    Write("set_comment", {"address": CRC, "type": "pre", "comment": ""}, {
        "fn/10001000/comment/10001000/pre": ("0x1000  4  calc_crc16", ABSENT)}, name="clear"),
    Write("batch_set_comments", {
        "address": STRLEN, "plate_comment": "Length of a C string.",
        "disassembly_comments": [{"address": STRLEN, "comment": "live eol"}]}, {
        "fn/100010b6/comment/100010b6/plate": (ABSENT, "Length of a C string."),
        "fn/100010b6/comment/100010b6/eol": (ABSENT, "live eol")}),
    Write("clear_function_comments", {"function": CRC}, {
        "fn/10001000/comment/10001000/pre": ("0x1000  4  calc_crc16", ABSENT)}),
    Write("create_label", {"address": "0x10001017", "name": "loop_top"}, {
        "fn/10001000/label/10001017/loop_top": (ABSENT, "USER_DEFINED")}),
    Write("delete_label", {"address": "0x10001017", "name": "loop_top"}, {
        "fn/10001000/label/10001017/loop_top": ("USER_DEFINED", ABSENT)},
        setup=(("create_label", {"address": "0x10001017", "name": "loop_top"}),)),
    Write("set_bookmark", {"address": GCD, "category": "Live", "comment": "note"}, {
        "bookmark/10001092/Live": (ABSENT, "note")}),
    Write("delete_bookmark", {"address": GCD, "category": "Live"}, {
        "bookmark/10001092/Live": ("note", ABSENT)},
        setup=(("set_bookmark", {"address": GCD, "category": "Live", "comment": "note"}),
               ("set_bookmark", {"address": GCD, "category": "Other", "comment": "keep"}))),
]

DATA = [
    Write("set_global", {
        "address": "0x10003004", "name": "g_dwCallCount", "type_name": "uint",
        "plate_comment": "Counts calls to stat_list_add."}, {
        "data/10003004": ("undefined4[4]", "uint[4]"),
        "global/10003004/g_dwCallCount": (ABSENT, "[Label] (uint) xrefs=2"),
        "comment/10003004/plate": (ABSENT, "Counts calls to stat_list_add.")}),
    Write("rename_symbol", {"target": "0x10003010", "new_name": "g_dwLastState"}, {
        "global/10003010/g_dwLastState": (ABSENT, "[Label] (undefined4) xrefs=2")}),
    Write("apply_data_type", {"address": "0x10003010", "type_name": "dword"}, {
        "data/10003010": ("undefined4[4]", "dword[4]")}),
    Write("apply_data_classification", {
        "address": "0x10003020", "classification": "PRIMITIVE",
        "type_definition": {"type": "dword"}, "name": "g_dwProbe"}, {
        "data/10003020": (ABSENT, "dword[4]"),
        "global/10003020/g_dwProbe": (ABSENT, "[Label] (dword) xrefs=0")}),
    Write("clear_data", {"address": "0x10003010"}, {
        "data/10003010": ("undefined4[4]", ABSENT)}),
    Write("disassemble_bytes", {"start_address": "0x1000108e", "length": 4}, {}),
    Write("add_memory_reference", {
        "from_address": "0x10003004", "to_address": "0x10002000", "source_type": "USER_DEFINED"}, {
        "references/10003004": (ABSENT, [TO_STRING])}),
    Write("remove_reference", {"from_address": "0x10003004", "to_address": "0x10002000"}, {
        "references/10003004": ([TO_STRING], ABSENT)},
        setup=(("add_memory_reference", {"from_address": "0x10003004",
                                         "to_address": "0x10002000"}),)),
    Write("set_equate", {
        "action": "apply", "name": "CRC_POLY", "value": "0x1021", "address": "0x10001062"}, {
        "equate/CRC_POLY": ANY}),
    Write("create_memory_block", MAKE_BLOCK[1], {"segment/LIVE": ANY}),
    Write("set_memory_block", {"block": "LIVE", "write": False}, {"segment/LIVE": ANY},
          setup=(MAKE_BLOCK,)),
    Write("set_program_option", {
        "group": "Program Information", "name": "LiveOption", "value": "x"}, {
        "option/Program Information/LiveOption": (ABSENT, "x")}),
    Write("remove_program_option", {"group": "Program Information", "name": "LiveOption"}, {
        "option/Program Information/LiveOption": ("x", ABSENT)},
        setup=(("set_program_option", {"group": "Program Information", "name": "LiveOption",
                                       "value": "x"}),)),
    Write("create_property_map", MAKE_MAP[1], {
        "propertymap/live_map": (ABSENT, {"name": "live_map", "value_type": "string", "size": 0})}),
    Write("set_property", {"map": "live_map", "address": CRC, "value": "v"}, {
        "propertymap/live_map": ANY}, setup=(MAKE_MAP,)),
    Write("remove_property", {"map": "live_map", "address": CRC}, {"propertymap/live_map": ANY},
          setup=(MAKE_MAP, ("set_property", {"map": "live_map", "address": CRC, "value": "v"}))),
    Write("delete_property_map", {"name": "live_map"}, {
        "propertymap/live_map": ({"name": "live_map", "value_type": "string", "size": 0}, ABSENT)},
        setup=(MAKE_MAP,)),
    Write("configure_analyzer", {"name": "ASCII Strings", "enabled": False}, {
        "analyzer/ASCII Strings": (True, False)}),
]

TYPES = [
    Write("create_struct", MAKE_NODE[1], {
        "type//Live/LiveNode": (ABSENT, "struct[8]"),
        "layout//Live/LiveNode": (ABSENT, NODE_LAYOUT),
        "type//*": ANY}),
    Write("recreate_struct", {
        "name": "LiveNode", "force": True,
        "fields": json.dumps([{"name": "nId", "type": "int"}, {"name": "pNext", "type": "void *"}])}, {
        "layout//Live/LiveNode": (NODE_LAYOUT, [field(0, 4, "int", "nId"), NODE_LAYOUT[1]])},
        setup=(MAKE_NODE, MAKE_OWNER)),
    Write("add_struct_field", {
        "struct_name": "LiveOwner", "field_name": "dwTail", "field_type": "uint"}, {
        "type//Live/LiveOwner": ("struct[12]", "struct[16]"),
        "layout//Live/LiveOwner": (OWNER_LAYOUT, OWNER_LAYOUT + [field(12, 4, "uint", "dwTail")])},
        setup=(MAKE_NODE, MAKE_OWNER)),
    Write("modify_struct_field", {
        "struct_name": "LiveOwner", "field_name": "dwCount", "new_name": "nCount", "new_type": "int"}, {
        "layout//Live/LiveOwner": (OWNER_LAYOUT, [OWNER_LAYOUT[0], field(8, 4, "int", "nCount")])},
        setup=(MAKE_NODE, MAKE_OWNER)),
    Write("remove_struct_field", {"struct_name": "LiveOwner", "field_name": "dwCount"}, {
        "layout//Live/LiveOwner": (OWNER_LAYOUT, OWNER_LAYOUT[:1])},
        setup=(MAKE_NODE, MAKE_OWNER)),
    Write("resize_struct", {"name": "LiveOwner", "new_size": 32}, {
        "type//Live/LiveOwner": ("struct[12]", "struct[32]")}, setup=(MAKE_NODE, MAKE_OWNER)),
    Write("rename_data_type", {"old_name": "LiveNode", "new_name": "LiveEntry"}, {
        "type//Live/LiveNode": ("struct[8]", ABSENT),
        "type//Live/LiveEntry": (ABSENT, "struct[8]"),
        "layout//Live/LiveNode": (NODE_LAYOUT, ABSENT),
        "layout//Live/LiveEntry": (ABSENT, NODE_LAYOUT),
        "layout//Live/LiveOwner": (OWNER_LAYOUT, [field(0, 8, "LiveEntry", "node"), OWNER_LAYOUT[1]])},
        setup=(MAKE_NODE, MAKE_OWNER)),
    # Cloning used to rename the source, so every user of LiveNode moved to LiveCopy.
    Write("clone_data_type", {"source_type": "LiveNode", "new_name": "LiveCopy"}, {
        "type//Live/LiveCopy": (ABSENT, "struct[8]"),
        "layout//Live/LiveCopy": (ABSENT, NODE_LAYOUT)}, setup=(MAKE_NODE, MAKE_OWNER)),
    Write("move_data_type_to_category", {"type_name": "LiveNode", "category_path": "/Moved"}, {
        "type//Live/LiveNode": ("struct[8]", ABSENT),
        "type//Moved/LiveNode": (ABSENT, "struct[8]"),
        "layout//Live/LiveNode": (NODE_LAYOUT, ABSENT),
        "layout//Moved/LiveNode": (ABSENT, NODE_LAYOUT)}, setup=(MAKE_NODE, MAKE_OWNER)),
    Write("delete_data_type", {"type_name": "LiveOwner"}, {
        "type//Live/LiveOwner": ("struct[12]", ABSENT),
        "layout//Live/LiveOwner": (OWNER_LAYOUT, ABSENT)}, setup=(MAKE_NODE, MAKE_OWNER)),
    Write("create_enum", {
        "name": "LiveKind", "values": json.dumps({"KIND_A": 0, "KIND_B": 1}),
        "category_path": "/Live"}, {"type//Live/LiveKind": (ABSENT, "enum[4]")}),
    Write("create_union", {
        "name": "LiveValue", "category_path": "/Live",
        "fields": json.dumps([{"name": "dwValue", "type": "uint"}, {"name": "nValue", "type": "int"}])}, {
        "type//Live/LiveValue": (ABSENT, "union[4]")}),
    Write("create_derived_type", {"kind": "typedef", "base_type": "uint", "name": "LiveId"}, {
        "type//LiveId": (ABSENT, "typedef[4]")}),
    Write("create_function_signature", {
        "name": "LiveCallback", "return_type": "int",
        "parameters": json.dumps([{"name": "n", "type": "int"}])}, {
        "type//LiveCallback": (ABSENT, "function[-1]")}),
    Write("create_data_type_category", {"category_path": "/LiveCategory"}, {}),
    Write("import_data_types", {
        "source": "struct ImportedPair { int a; int b; };", "format": "c"}, {
        "type//*ImportedPair": (ABSENT, "struct[8]"),
        "layout//*ImportedPair": (ABSENT, [field(0, 4, "int", "a"), field(4, 4, "int", "b")])}),
    Write("resolve_duplicate_type", {"type_name": "LiveNode"}, {
        "type//Demangler/LiveNode": ("struct[1]", ABSENT),
        "layout//Demangler/LiveNode": (ANY, ABSENT)},
        setup=(("create_struct", {
            "name": "LiveNode", "category_path": "/Demangler",
            "fields": json.dumps([{"name": "stub", "type": "byte"}])}), MAKE_NODE)),
]


@pytest.mark.parametrize("case", FUNCTIONS + COMMENTS_AND_LABELS + DATA + TYPES, ids=case_id)
def test_a_write_changes_what_it_says_and_nothing_else(pristine, case):
    check_write(pristine, case)
