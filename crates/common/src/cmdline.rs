//! Splitting a Windows command line into `argv` as the UCRT's start-up code does.
//!
//! A client that has only a command line — the hook in `ninja.exe` gets what ninja
//! passed to `CreateProcessA` — still has to send `argv`, because that is what a warm
//! job's `main` is called with (the command line itself goes along for
//! `GetCommandLineW`). A cold process's `main` gets the UCRT's split, so that is the
//! rule here, the same one `lit/buildozer_lit_shim.py`'s `parse_command_line`
//! implements:
//!
//! * `argv[0]`: quotes toggle, nothing is escaped, it ends at an unquoted space or tab.
//! * the rest: `2n` backslashes before a quote are `n` backslashes and the quote
//!   opens or closes a quoted part; `2n+1` are `n` backslashes and a literal quote;
//!   inside a quoted part `""` is a literal quote; backslashes not before a quote are
//!   literal; arguments are separated by unquoted spaces and tabs.
//!
//! Also the reverse ([`join`], as `buildozer run` quotes), and the reading of the
//! `cmd.exe /C "cd /D DIR && tool ... && ..."` lines CMake writes into build.ninja
//! ([`parse_cmd_c`]), which `buildozer ninja` runs as steps without cmd.exe.

/// `argv` as one command line, quoted as `std::process::Command` quotes it: the
/// program always in quotes and never escaped, an argument in quotes only when it is
/// empty or has a space or a tab, and backslashes doubled only before a quote. It is
/// what `buildozer run` gives its program, cold (through `Command`) and warm (the
/// bootstrap's `cmdline::build` follows the same rule).
pub fn join(argv: &[String]) -> String {
    let mut line = String::new();
    for (i, arg) in argv.iter().enumerate() {
        if i == 0 {
            line.push('"');
            line.push_str(arg);
            line.push('"');
            continue;
        }
        line.push(' ');
        let quote = arg.is_empty() || arg.contains([' ', '\t']);
        if quote {
            line.push('"');
        }
        let mut backslashes = 0usize;
        for c in arg.chars() {
            if c == '\\' {
                backslashes += 1;
            } else {
                if c == '"' {
                    // n more, for 2n+1 in all: the quote is a character, not a delimiter.
                    line.extend(std::iter::repeat_n('\\', backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(c);
        }
        if quote {
            // n more, for 2n in all: the closing quote stays a delimiter.
            line.extend(std::iter::repeat_n('\\', backslashes));
            line.push('"');
        }
    }
    line
}

/// The program token of a command line as written, quotes included, and what follows
/// it: `argv[0]`'s rule (quotes toggle, it ends at an unquoted space or tab).
pub fn split_program(line: &str) -> (&str, &str) {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return (&line[..i], &line[i..]),
            _ => {}
        }
    }
    (line, "")
}

/// One step of a `cmd.exe /C "..."` line, as [`parse_cmd_c`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdStep {
    /// `cd .`: the directory stays.
    Stay,
    /// `cd /D DIR`, with DIR as written, without its quotes.
    Cd(String),
    /// A program: its token without quotes, and the command line cmd.exe gives it.
    Run { program: String, line: String },
}

/// The steps of what follows `cmd.exe` in a command line, when it is exactly
/// ` /C "STEP && STEP && ..."` and nothing in it is something cmd.exe would interpret
/// beyond `&&` and the builtins `cd .` and `cd /D DIR`. An error says why not; such a
/// line is for the real cmd.exe.
///
/// Observed of cmd.exe (Windows 11), and so done here:
/// * The first quote after `/C ` and the last character of the line, a quote, are
///   removed; what is between is the command. (A line with exactly those two quotes
///   and no special character between them may keep its quotes: refused.)
/// * `&&` outside quotes separates steps, inside quotes it is text; every quote
///   toggles, and a backslash escapes nothing.
/// * A program step's command line is the program token as written (quotes kept),
///   a space, and the rest of the step verbatim: its leading spaces and the spaces
///   before the next `&&` included.
pub fn parse_cmd_c(after_program: &str) -> Result<Vec<CmdStep>, String> {
    let inner = after_program
        .strip_prefix(" /C \"")
        .or_else(|| after_program.strip_prefix(" /c \""))
        .ok_or("not exactly /C \"...\"")?;
    let inner = inner.strip_suffix('"').ok_or("not exactly /C \"...\"")?;
    if let Some(c) = inner.chars().find(|c| matches!(c, '|' | '<' | '>' | '^' | '%' | '!') || c.is_control()) {
        return Err(format!("{c:?}, which cmd.exe would interpret"));
    }
    if inner.matches('"').count() % 2 != 0 {
        return Err("unbalanced quotes".into());
    }
    if !inner.contains('"') && !inner.contains('&') {
        return Err("a single unquoted command, whose quotes cmd.exe may keep".into());
    }

    // Split at && outside quotes.
    let chars: Vec<(usize, char)> = inner.char_indices().collect();
    let mut texts = Vec::new();
    let mut quoted = false;
    let mut start = 0usize;
    let mut k = 0usize;
    while k < chars.len() {
        let (i, c) = chars[k];
        match c {
            '"' => quoted = !quoted,
            // Inside quotes cmd.exe passes `&` on as a character.
            '&' if quoted => {}
            '&' => {
                let next = chars.get(k + 1).map(|p| p.1);
                let after = chars.get(k + 2).map(|p| p.1);
                if next != Some('&') || after == Some('&') {
                    return Err("an & that is not &&".into());
                }
                texts.push(&inner[start..i]);
                start = i + 2;
                k += 2;
                continue;
            }
            '(' | ')' if !quoted => return Err("a parenthesis outside quotes".into()),
            _ => {}
        }
        k += 1;
    }
    texts.push(&inner[start..]);
    texts.into_iter().map(parse_cmd_step).collect()
}

fn parse_cmd_step(text: &str) -> Result<CmdStep, String> {
    let body = text.trim_start_matches(' ');
    if body.trim_end_matches(' ').is_empty() {
        return Err("an empty step".into());
    }
    if body.starts_with('@') {
        return Err("a step starting with @".into());
    }
    let (raw, unquoted, rest) = if let Some(q) = body.strip_prefix('"') {
        let end = q.find('"').ok_or("unbalanced quotes")?;
        let rest = &q[end + 1..];
        if !(rest.is_empty() || rest.starts_with(' ')) {
            return Err("text right after a quoted program".into());
        }
        (&body[..end + 2], &q[..end], rest)
    } else {
        let end = body.find(' ').unwrap_or(body.len());
        let raw = &body[..end];
        if raw.contains('"') {
            return Err("a quote inside the program name".into());
        }
        (raw, raw, &body[end..])
    };
    if unquoted.is_empty() {
        return Err("an empty program name".into());
    }
    if raw == unquoted && raw.contains(['/', '=', ';', ',', '+']) {
        // cmd.exe splits an unquoted command name at these.
        return Err(format!("{raw}: an unquoted name with a character cmd.exe splits at"));
    }
    if unquoted.eq_ignore_ascii_case("cd") {
        let args = rest.trim_matches(' ');
        if args == "." {
            return Ok(CmdStep::Stay);
        }
        let dir = args
            .strip_prefix("/D ")
            .or_else(|| args.strip_prefix("/d "))
            .ok_or_else(|| format!("cd {args}: only `cd .` and `cd /D DIR` are understood"))?
            .trim_start_matches(' ');
        let dir = match dir.strip_prefix('"') {
            Some(q) => q.strip_suffix('"').filter(|d| !d.contains('"')).ok_or("cd /D with odd quotes")?,
            None if dir.contains([' ', '"']) => return Err("cd /D with a space in an unquoted directory".into()),
            None => dir,
        };
        if dir.is_empty() {
            return Err("cd /D without a directory".into());
        }
        return Ok(CmdStep::Cd(dir.to_string()));
    }
    if rest.trim_matches(' ').is_empty() {
        return Err("a program without arguments".into());
    }
    Ok(CmdStep::Run { program: unquoted.to_string(), line: format!("{raw} {rest}") })
}

/// `argv` as the UCRT would split `line`.
pub fn parse(line: &str) -> Vec<String> {
    let c: Vec<char> = line.chars().collect();
    let n = c.len();
    let mut i = 0usize;
    let mut argv = Vec::new();

    let mut arg = String::new();
    let mut quoted = false;
    while i < n {
        if c[i] == '"' {
            quoted = !quoted;
            i += 1;
            continue;
        }
        if !quoted && (c[i] == ' ' || c[i] == '\t') {
            break;
        }
        arg.push(c[i]);
        i += 1;
    }
    argv.push(arg);

    let mut quoted = false;
    loop {
        while i < n && (c[i] == ' ' || c[i] == '\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut arg = String::new();
        loop {
            let mut backslashes = 0usize;
            while i < n && c[i] == '\\' {
                backslashes += 1;
                i += 1;
            }
            let mut copy = true;
            if i < n && c[i] == '"' {
                if backslashes % 2 == 0 {
                    if quoted && i + 1 < n && c[i + 1] == '"' {
                        i += 1;
                    } else {
                        copy = false;
                        quoted = !quoted;
                    }
                }
                backslashes /= 2;
            }
            arg.extend(std::iter::repeat_n('\\', backslashes));
            if i >= n || (!quoted && (c[i] == ' ' || c[i] == '\t')) {
                break;
            }
            if copy {
                arg.push(c[i]);
            }
            i += 1;
        }
        argv.push(arg);
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Vec<String> {
        parse(line)
    }

    #[test]
    fn the_program_name_is_read_without_escapes() {
        assert_eq!(p(r"C:\a\b.exe x"), [r"C:\a\b.exe", "x"]);
        assert_eq!(p(r#""C:\Program Files\b.exe" x"#), [r"C:\Program Files\b.exe", "x"]);
        // A trailing backslash before the closing quote is still one backslash.
        assert_eq!(p(r#""C:\dir\"x y"#), [r"C:\dir\x", "y"]);
        assert_eq!(p(""), [""]);
    }

    #[test]
    fn arguments_follow_the_backslash_and_quote_rules() {
        assert_eq!(p(r#"a "b c" d"#), ["a", "b c", "d"]);
        assert_eq!(p(r#"a \"b"#), ["a", "\"b"]);
        assert_eq!(p(r#"a \\"b c""#), ["a", r"\b c"]);
        assert_eq!(p(r#"a \\\"b"#), ["a", r#"\"b"#]);
        assert_eq!(p(r"a b\c\\d"), ["a", r"b\c\\d"]);
        assert_eq!(p(r#"a "b""c""#), ["a", r#"b"c"#], "a doubled quote inside quotes is literal");
        assert_eq!(p(r#"a """#), ["a", ""], "an empty quoted argument");
        assert_eq!(p("a \t b\t"), ["a", "b"]);
        assert_eq!(p(r#"a "C:\dir\\" b"#), ["a", r"C:\dir\", "b"]);
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn join_quotes_as_std_process_command_does() {
        assert_eq!(join(&strings(&[r"C:\t\cl.exe", "/c", r"a\b.cpp", r"/Fo..\out\"])), r#""C:\t\cl.exe" /c a\b.cpp /Fo..\out\"#);
        assert_eq!(join(&strings(&["x", "a b", "", "c\td"])), "\"x\" \"a b\" \"\" \"c\td\"");
        assert_eq!(join(&strings(&["x", r#"-DX="1""#, r"a b\"])), r#""x" -DX=\"1\" "a b\\""#);
        // What it joins, `parse` splits back.
        let argv = strings(&[r"C:\a b\c.exe", r#"q"r"#, r"d\\", "e f", r#"g\"h"#, ""]);
        assert_eq!(parse(&join(&argv)), argv);
    }

    #[test]
    fn split_program_keeps_the_token_as_written() {
        assert_eq!(split_program(r#"C:\WINDOWS\system32\cmd.exe /C "x""#), (r"C:\WINDOWS\system32\cmd.exe", r#" /C "x""#));
        assert_eq!(split_program(r#""C:\a b\c.exe" d"#), (r#""C:\a b\c.exe""#, " d"));
        assert_eq!(split_program("alone"), ("alone", ""));
    }

    fn run(program: &str, line: &str) -> CmdStep {
        CmdStep::Run { program: program.into(), line: line.into() }
    }

    #[test]
    fn a_tablegen_line_is_three_steps() {
        let line = r#" /C "cd /D C:\b\include\llvm\IR && C:\b\bin\llvm-min-tblgen.exe -gen-attrs -IC:/s/include C:/s/Attributes.td --write-if-changed -o Attributes.inc -d Attributes.inc.d && "C:\Program Files\CMake\bin\cmake.exe" -E cmake_transform_depfile Ninja gccdepfile C:/s C:/s/IR C:/b C:/b/IR C:/b/IR/Attributes.inc.d C:/b/CMakeFiles/d/x.d""#;
        assert_eq!(
            parse_cmd_c(line).unwrap(),
            [
                CmdStep::Cd(r"C:\b\include\llvm\IR".into()),
                run(
                    r"C:\b\bin\llvm-min-tblgen.exe",
                    r"C:\b\bin\llvm-min-tblgen.exe  -gen-attrs -IC:/s/include C:/s/Attributes.td --write-if-changed -o Attributes.inc -d Attributes.inc.d "
                ),
                run(
                    r"C:\Program Files\CMake\bin\cmake.exe",
                    r#""C:\Program Files\CMake\bin\cmake.exe"  -E cmake_transform_depfile Ninja gccdepfile C:/s C:/s/IR C:/b C:/b/IR C:/b/IR/Attributes.inc.d C:/b/CMakeFiles/d/x.d"#
                ),
            ]
        );
    }

    #[test]
    fn a_library_line_keeps_its_spaces() {
        let line = r#" /C "cd . && "C:\Program Files\LLVM\bin\llvm-lib.exe" /nologo /out:lib\X.lib a.obj  b.obj && cd .""#;
        assert_eq!(
            parse_cmd_c(line).unwrap(),
            [
                CmdStep::Stay,
                run(r"C:\Program Files\LLVM\bin\llvm-lib.exe", r#""C:\Program Files\LLVM\bin\llvm-lib.exe"  /nologo /out:lib\X.lib a.obj  b.obj "#),
                CmdStep::Stay,
            ]
        );
    }

    #[test]
    fn quotes_parentheses_and_ampersands_inside_quotes_are_text() {
        let line = r#" /C "cd /D "C:\Program Files (x86)\x" && "C:\Program Files (x86)\t\a.exe" "q && r" "(s)"""#;
        assert_eq!(
            parse_cmd_c(line).unwrap(),
            [
                CmdStep::Cd(r"C:\Program Files (x86)\x".into()),
                run(r"C:\Program Files (x86)\t\a.exe", r#""C:\Program Files (x86)\t\a.exe"  "q && r" "(s)""#),
            ]
        );
        // A backslash does not escape a quote for cmd.exe: `\"` opens a quoted part,
        // and the && after it is text.
        assert_eq!(
            parse_cmd_c(r#" /C "C:\t\a.exe x\" && C:\t\b.exe y"""#).unwrap(),
            [run(r"C:\t\a.exe", r#"C:\t\a.exe  x\" && C:\t\b.exe y""#)]
        );
    }

    #[test]
    fn what_cmd_would_interpret_is_refused() {
        let refused = [
            r#" /C "C:\t\a.exe x | C:\t\b.exe""#,
            r#" /C "C:\t\a.exe < in.txt && cd .""#,
            r#" /C "C:\t\a.exe > out.txt && cd .""#,
            r#" /C "C:\t\a.exe ^x && cd .""#,
            r#" /C "C:\t\a.exe %PATH% && cd .""#,
            r#" /C "C:\t\a.exe !x! && cd .""#,
            r#" /C "C:\t\a.exe x & C:\t\b.exe""#,
            r#" /C "C:\t\a.exe x || C:\t\b.exe""#,
            r#" /C "C:\t\a.exe x &&& C:\t\b.exe""#,
            " /C \"C:\\t\\a.exe x\n && cd .\"",
            r#" /C "(C:\t\a.exe x) && cd .""#,
            r#" /C "@C:\t\a.exe x && cd .""#,
            r#" /C "C:\t\a.exe (x) && cd .""#,
            r#" /C "cd /D C:\x && cd C:\y && C:\t\a.exe x""#,
            r#" /C "cd /D C:\x y && C:\t\a.exe x""#,
            r#" /C "cd /D && C:\t\a.exe x""#,
            r#" /C "cd .. && C:\t\a.exe x""#,
            r#" /C "C:\t\a.exe x && ""#,
            r#" /C "C:\t\a.exe x && C:\t\b.exe""#,
            r#" /C "C:/t/a.exe x && cd .""#,
            r#" /C "C:\t\a.exe "x && cd .""#,
            r#" /C "C:\t\a.exe x""#,
            r#" /S /C "C:\t\a.exe x && cd .""#,
            r#" /C "C:\t\a.exe x && cd ." "#,
            r#" /C C:\t\a.exe x && cd ."#,
            r#" /K "C:\t\a.exe x && cd .""#,
            r#" /C """#,
        ];
        for line in refused {
            assert!(parse_cmd_c(line).is_err(), "{line:?} was accepted: {:?}", parse_cmd_c(line));
        }
    }

    #[test]
    fn a_ninja_compile_line_splits_as_its_compiler_would_see_it() {
        let line = r#"C:\t\bin\clang-cl.exe  /nologo -TP -DX=\"1\" -IC:\inc /Fo"a b.obj" -c -- C:\src\a.cpp"#;
        assert_eq!(
            p(line),
            [r"C:\t\bin\clang-cl.exe", "/nologo", "-TP", r#"-DX="1""#, r"-IC:\inc", "/Foa b.obj", "-c", "--", r"C:\src\a.cpp"]
        );
    }
}
