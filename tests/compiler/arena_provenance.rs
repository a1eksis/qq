use crate::common::TempDir;
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use std::path::PathBuf;

fn std_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std")
}

fn check_std(dir: &TempDir, src: &str) -> (bool, String) {
    let p = dir.write("case.qq", src);
    let sd = std_root();
    match load_and_check_opts_std(&[p], CheckOpts::default(), Some(sd.as_path())) {
        Ok((sm, _, diags)) => (true, diags.render_json(&sm)),
        Err((sm, diags)) => (false, diags.render_json(&sm)),
    }
}

#[track_caller]
fn rejects(dir: &TempDir, name: &str, src: &str, code: &str) {
    let (ok, json) = check_std(dir, src);
    assert!(!ok, "{name} unexpectedly compiled");
    assert!(json.contains(&format!("\"code\":\"{code}\"")), "{name}: expected {code}, got {json}");
}

#[track_caller]
fn accepts(dir: &TempDir, name: &str, src: &str) {
    let (ok, json) = check_std(dir, src);
    assert!(ok, "{name} failed to compile: {json}");
}

#[test]
fn arena_vec_transitive_provenance() {
    let dir = TempDir::new("arena_vec_prov");
    for (name, body) in [
        ("vec_get_before", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); s=v.get(0); a.close(); _=s.len"),
        ("vec_last_before", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); s=v.last() ?? \"\"; a.close(); _=s.len"),
        ("vec_pop_before", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); s=v.pop() ?? \"\"; a.close(); _=s.len"),
        ("vec_swap_remove", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); s=v.swap_remove(0); a.close(); _=s.len"),
        ("vec_as_slice", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); sl=v.as_slice(); a.close(); _=sl[0].len"),
        ("vec_as_const_slice", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); sl=v.as_const_slice(); a.close(); _=sl[0].len"),
        ("vec_from", "arr=[a.dup(\"hi\") ?? \"\"]; v=vec.from<str>(arr[..]); s=v.get(0); a.close(); _=s.len"),
        ("vec_set", "v=vec.new<str>(); v.push(\"x\"); v.set(0, a.dup(\"hi\") ?? \"\"); a.close(); _=v[0].len"),
        ("vec_reset", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); a.reset(); _=v[0].len"),
        ("vec_ptr_push", "v=vec.new<str>(); p=&v; p.push(a.dup(\"hi\") ?? \"\"); a.close(); _=v[0].len"),
        ("vec_ptr_get", "v=vec.new<str>(); p=&v; p.push(a.dup(\"hi\") ?? \"\"); s=p.get(0); a.close(); _=s.len"),
        ("vec_ptr_last", "v=vec.new<str>(); p=&v; p.push(a.dup(\"hi\") ?? \"\"); s=p.last() ?? \"\"; a.close(); _=s.len"),
        ("vec_ptr_as_slice", "v=vec.new<str>(); p=&v; p.push(a.dup(\"hi\") ?? \"\"); sl=p.as_slice(); a.close(); _=sl[0].len"),
        ("vec_slice_assign", "v=vec.new<str>(); v.push(\"x\"); sl=v.as_slice(); sl[0]=a.dup(\"hi\") ?? \"\"; a.close(); _=v[0].len"),
        ("vec_into_iter", "v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\"); it=v.into_iter(); s=it.next() ?? \"\"; a.close(); _=s.len"),
        ("vec_filled", "v=vec.filled<str>(2, a.dup(\"hi\") ?? \"\"); s=v.get(0); a.close(); _=s.len"),
        ("vec_extend_slice", "arr=[a.dup(\"hi\") ?? \"\"]; v=vec.new<str>(); v.extend_slice(arr[..]); s=v.get(0); a.close(); _=s.len"),
    ] {
        let src = format!("import std/mem; import std/vec\nmain() uses alloc:\n a=mem.arena_new(4096)\n {body}\n");
        rejects(&dir, name, &src, "E130");
    }
    accepts(&dir, "vec_pos_before_close", "import std/mem; import std/vec\nmain() uses alloc:\n a=mem.arena_new(4096); v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\")\n _=v.get(0).len\n if s=v.last(): _=s.len\n a.close()\n");
    accepts(&dir, "vec_pos_clear_reset", "import std/mem; import std/vec\nmain() uses alloc:\n a=mem.arena_new(4096); v=vec.new<str>(); v.push(a.dup(\"hi\") ?? \"\")\n v.clear(); a.reset(); v.push(\"safe\"); _=v[0].len\n");
}

#[test]
fn arena_parser_and_struct_provenance() {
    let dir = TempDir::new("arena_parser_prov");
    for (name, src) in [
        ("bytes_before", "import std/mem; import std/bytes\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"hello\") ?? \"\"; r=bytes.reader(s as const []byte)\n b=r.take(3) !_: return\n a.close(); _=b.len\n"),
        ("bytes_after", "import std/mem; import std/bytes\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"hello\") ?? \"\"; r=bytes.reader(s as const []byte)\n a.close()\n b=r.take(3) !_: return\n _=b.len\n"),
        ("json_parser", "import std/mem; import std/json\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"\\\"hi\\\"\") ?? \"\"; p=json.parser(s)\n v=p.parse_raw_str() ?? \"\"; a.close(); _=v.len\n"),
        ("json_obj_iter", "import std/mem; import std/json\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"{\\\"k\\\":\\\"v\\\"}\") ?? \"\"; it=json.obj_iter(s)\n a.close()\n if kv=it.next(): _=kv.0.len\n"),
        ("xml_scanner", "import std/mem; import std/xml\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"<a>hi</a>\") ?? \"\"; sc=xml.scanner(s)\n t=sc.next() !_: return\n a.close(); _=t.name.len\n"),
        ("cookies_reader", "import std/mem; import std/cookies\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"a=1\") ?? \"\"; r=cookies.reader(s)\n p=r.next() !_: return\n a.close()\n if x=p: _=x.value.len\n"),
        ("multipart_reader", "import std/mem; import std/multipart\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"--b\\r\\nContent-Disposition: form-data; name=\\\"x\\\"\\r\\n\\r\\nhi\\r\\n--b--\") ?? \"\"\n r=multipart.reader(s, \"multipart/form-data; boundary=b\") !_: return\n p=r.next() !_: return\n a.close()\n if x=p: _=x.data.len\n"),
        ("csv_row", "import std/mem; import std/csv\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"a,b\\n1,2\\n\") ?? \"\"; r=csv.reader(s); row=csv.row_new()\n _=r.next_row(&row) !_: return\n v=row.get(0); a.close(); _=v.len\n"),
        ("csv_table", "import std/mem; import std/csv\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"a,b\\n1,2\\n\") ?? \"\"\n t=csv.parse_all(s) !_: return\n v=t.get(0, 0); a.close(); _=v.len\n"),
        ("tar_archive", "import std/mem; import std/tar\nmain() uses alloc:\n a=mem.arena_new(4096); s=a.dup(\"0123456789\") ?? \"\"\n ar=tar.parse_str(s, 16, 4096) !_: return\n d=ar.entry_data(0); a.close(); _=d.len\n"),
        ("struct_ptr_write", "import std/mem\nstruct BoxS: x str\nmain() uses alloc:\n a=mem.arena_new(4096); s=BoxS{x=\"init\"}; p=&s; p.x=a.dup(\"hi\") ?? \"\"; a.close(); _=s.x.len\n"),
        ("struct_ptr_read", "import std/mem\nstruct BoxS: x str\nmain() uses alloc:\n a=mem.arena_new(4096); s=BoxS{x=\"init\"}; p=&s; p.x=a.dup(\"hi\") ?? \"\"; a.close(); _=p.x.len\n"),
    ] {
        rejects(&dir, name, src, "E130");
    }
}

#[test]
fn cell_view_free_constraint() {
    let dir = TempDir::new("cell_view_free");
    for (name, src) in [
        ("cell_str_closure", "import std/cell; import std/str\nmain() uses alloc:\n c=cell.new<str>(\"init\"); f=|| c.get(); b=str.buf_from(\"dyn\"); c.set(b.as_str()); b.push(\"x\"); _=f().len\n"),
        ("cell_str_ptr_alias", "import std/cell; import std/str\nmain() uses alloc:\n c=cell.new<str>(\"init\"); p const *cell.Cell<str>=&c; b=str.buf_from(\"dyn\"); c.set(b.as_str()); s=p.get(); b.push(\"x\"); _=s.len\n"),
        ("cell_opt_str", "import std/cell\nmain() { c=cell.new<?str>(\"a\"); if s=c.get(): _=s.len }\n"),
    ] {
        rejects(&dir, name, src, "E134");
    }
    accepts(&dir, "cell_int_ok", "import std/cell\nmain() { c=cell.new<int>(42); c.set(99); _=c.get() }\n");
}
