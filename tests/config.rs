use don::config::Config;

#[test]
fn roundtrip() {
    let c = Config {
        upx_path: Some("C:\\tools\\upx.exe".into()),
        diec_path: None,
        ..Default::default()
    };
    let text = c.render();
    let back = Config::parse(&text);
    assert_eq!(c, back);
}

#[test]
fn parse_ignores_comments_blanks_and_unknown_keys() {
    let text = "# comment\n\nupx_path = \"C:\\upx.exe\"\nunknown = 5\ndiec_path = \"\"\n";
    let c = Config::parse(text);
    assert_eq!(c.upx_path.as_deref(), Some("C:\\upx.exe"));
    assert_eq!(c.diec_path, None);
}

#[test]
fn parse_single_quotes_and_empty() {
    let c = Config::parse("upx_path = '/opt/upx'\n");
    assert_eq!(c.upx_path.as_deref(), Some("/opt/upx"));
    assert_eq!(Config::parse(""), Config::default());
}
