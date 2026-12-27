# Structure resize workflow (MCP)

Generic guidance for growing, shrinking, or rebuilding C/C++ structures in Ghidra via MCP. Examples use typical Win32/MSVC PE layouts (`MyStruct`, `Widget`); substitute your program's recovered type names.

## When to use which tool

| Goal | Tool |
| ------ | ------ |
| Create a new struct | `create_struct` |
| 1-byte demangler/placeholder blocks same name | `create_struct` with `replace_placeholder=true`, or `resolve_duplicate_type` then `create_struct` |
| Grow/shrink total size, keep fields that still fit | `resize_struct` |
| Replace entire layout (export → edit → re-import) | `recreate_struct` |
| Change one field's type (or embed a struct by value) | `modify_struct_field` with `new_type` |
| Remove unused `/Demangler` stub | `resolve_duplicate_type` |
| Fix `void * this` after member-function prototype | `set_function_this_type` |

## Example: grow `Widget` (0x40 → 0x60)

After field recovery, you may need padding for a vtable tail or trailing members:

```http
POST /resize_struct
{"name":"Widget","new_size":96,"preserve_fields":true,"force":false}
```

(`96` = `0x60` decimal.) Defined fields whose end offset fits within `new_size` are kept; growth pads with undefined filler.

## `resize_struct`

```http
POST /resize_struct
{"name":"MyStruct","new_size":64,"preserve_fields":true,"force":false}
```

- **`preserve_fields`** (default `true`): defined fields whose end offset fits within `new_size` are kept; growth pads with undefined filler.
- **`force`**: allow shrink past defined fields (clips trailing layout). Prefer `recreate_struct` when you need a new field map.

Shrinking from `0x40` (64) to `0x30` (48) without `force` fails if a field extends past byte 48 — the error suggests `force=true` or `recreate_struct`.

## `recreate_struct`

Replaces a structure's fields from a `fields` JSON array (same shape as `create_struct`) in one transaction:

```http
POST /recreate_struct
{"name":"MyStruct","category_path":"/MyTypes","force":true,"fields":[{"name":"magic","type":"uint","offset":0},{"name":"length","type":"uint","offset":4}]}
```

- **An existing structure is rewritten in place**, so every type that embeds it or points at it keeps using it. Before #722 it was deleted and re-added, and Ghidra answers a delete by turning every dependent field into `-BAD-` with a `Type '…' was deleted` comment.
- A 1-byte placeholder (typically `/Demangler`) is replaced without `force` while `replace_placeholder` is true (the default). A full-sized structure needs `force=true`.
- An embedded copy that has no room to grow (the field after it is in the way) keeps its old length, also when it is several levels up; the response lists each one under `warnings`. Make room in the parent, then set the field's type again with `modify_struct_field`.
- Packing and minimum alignment are kept. If a packed structure cannot give the offsets or size you ask for, packing is turned off, the alignment is kept, and `warnings` says so.
- `category_path` (or `category`) limits the lookup to that category, and is where a new structure is created. Without it the name is matched in any category and a new structure goes in the root.
- `description` replaces the description; leave it out to keep the existing one.
- An existing type of another kind (union, typedef, enum) cannot be rewritten as a structure: it is deleted and replaced, under the same name and category, which breaks what used it. That takes `force=true`, unless it is a 1-byte placeholder.
- If any field fails to resolve, nothing changes.

Use when `resize_struct` cannot apply or you are rebuilding from `get_struct_layout` output.

### Repairing `-BAD-` fields

When a type is deleted, Ghidra sets each field that used it to `-BAD-` and prepends `Type 'X' was deleted` to the field comment. `get_struct_layout` returns field comments, so the marker shows which type each `-BAD-` field had. Recreate that type, then retype the field with `modify_struct_field` (`new_type`); retyping removes the marker and keeps any comment text after it.

## `create_struct` vs duplicates

If creation fails with "already exists":

1. Check size via `get_type_size` / `get_struct_layout`.
2. 1-byte stub → `replace_placeholder=true` or `resolve_duplicate_type`.
3. Full struct already present → `resize_struct` or `recreate_struct` instead of a second `create_struct`.

## Member functions (`__thiscall`)

Ghidra's implicit `this` is an **auto-parameter**: with auto-storage it cannot be retyped directly (the API rejects it as immutable). Instead, the auto-`this` type is derived from the function's **parent class namespace**, matched by name to a same-named structure. So `set_function_this_type` does not retype `this` — it associates the function with class `Widget` (creating the `GhidraClass` if needed and moving the function into it). No custom storage is used.

Prerequisite: a structure named `Widget` must exist (`create_struct`). Then:

```http
POST /set_function_prototype
{"function_address":"0x401000","prototype":"int __thiscall Widget_OnClick(uint msg)","calling_convention":"__thiscall"}

POST /set_function_this_type
{"function_address":"0x401000","this_type":"Widget *"}

GET /force_decompile?function_address=0x401000
```

After this the function appears as `Widget::Widget_OnClick` and the decompiler shows `this->member`, not `void *`.

**Pass:** decompilation shows `this->member`; the function is listed under class `Widget` in the Symbol Tree.

## Related

- Manual checks: [TESTING.md](TESTING.md)
- Contributing policy: [CONTRIBUTING.md](../CONTRIBUTING.md)
