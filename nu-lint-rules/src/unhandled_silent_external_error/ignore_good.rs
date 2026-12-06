use super::RULE;

// Statements: nu 0.117 raises on a non-zero exit.
#[test]
fn ignore_bare_statement() {
    RULE.assert_ignores("^git commit -m 'test'");
}

#[test]
fn ignore_statement_with_input() {
    RULE.assert_ignores("$password | ^docker login --password-stdin registry");
}

#[test]
fn ignore_non_tail_statement_into_lines() {
    RULE.assert_ignores(
        r#"
        ^git fetch | lines
        print done
    "#,
    );
}

#[test]
fn ignore_non_tail_external_pipe() {
    RULE.assert_ignores(
        r#"
        ^tar -cf - . | ^ssh host 'tar -xf -'
        print done
    "#,
    );
}

#[test]
fn ignore_file_tail_external_pipe() {
    RULE.assert_ignores("^tar -cf - . | ^ssh host 'tar -xf -'");
}

#[test]
fn ignore_file_tail_lines() {
    RULE.assert_ignores("^git fetch | lines");
}

#[test]
fn ignore_if_statement_external_pipe() {
    RULE.assert_ignores(
        r#"
        def deploy [] {
            if true { ^tar -cf - . | ^ssh host 'tar -xf -' }
            print done
        }
    "#,
    );
}

// Collected values: nu raises as well.
#[test]
fn ignore_let_bound_bare() {
    RULE.assert_ignores("let out = ^git rev-parse HEAD");
}

#[test]
fn ignore_collected_str_trim() {
    RULE.assert_ignores("let sha = ^git rev-parse HEAD | str trim");
}

#[test]
fn ignore_collected_from_json() {
    RULE.assert_ignores("let data = ^curl -fsS https://example.com | from json");
}

#[test]
fn ignore_collected_split_row() {
    RULE.assert_ignores("let parts = ^git ls-files -z | split row (char nul)");
}

#[test]
fn ignore_subexpression() {
    RULE.assert_ignores("print (^git rev-parse HEAD)");
}

#[test]
fn ignore_saved() {
    RULE.assert_ignores("^curl -fsS https://example.com | save -f out.html");
}

#[test]
fn ignore_def_tail_not_streamed() {
    RULE.assert_ignores(
        r#"
        def head-sha [] { ^git rev-parse HEAD }
        let sha = head-sha | str trim
    "#,
    );
}

#[test]
fn ignore_each_closure_tail() {
    RULE.assert_ignores("[a b] | each {|u| ^curl $u }");
}

#[test]
fn ignore_subexpression_collected() {
    RULE.assert_ignores("let sha = (^git rev-parse HEAD) | str trim");
}

#[test]
fn ignore_with_env_statement() {
    RULE.assert_ignores("with-env {A: 1} { ^sh install.sh }");
}

// Handled explicitly.
#[test]
fn ignore_complete() {
    RULE.assert_ignores("let r = ^git ls-files | complete");
}

#[test]
fn ignore_do_ignore_errors_complete() {
    RULE.assert_ignores("let r = do --ignore-errors { ^docker rm -f c } | complete");
}

#[test]
fn ignore_do_complete_streaming_inside() {
    RULE.assert_ignores("let r = do { ^git ls-files | lines } | complete");
}

#[test]
fn ignore_do_ignore_errors() {
    RULE.assert_ignores("let n = do -i { ^git ls-files | lines }");
}

#[test]
fn ignore_try() {
    RULE.assert_ignores("let files = try { ^git ls-files | lines } catch { [] }");
}
