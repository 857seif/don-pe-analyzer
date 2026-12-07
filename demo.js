(function () {
  var D = window.DEMO;
  var state = { sample: D.samples[0].id, module: "summary", tab: "overview", lang: "en" };

  var strings = {
    en: {
      site: "Back to site",
      triage: "Triage",
      openfile: "Open file",
      about: "About this demo",
      star: "Star on GitHub",
      lang: "Language",
      everyPage: "every page of this group",
      statusRight: "static analysis only: the file is never executed",
      bannerTitle: "You are using a replica of Don.",
      bannerBody: "Every panel below is real Don output, captured once on this file. Nothing runs in your browser and nothing on this page was typed by hand. The sample is a synthetic PE written for this demo: its imports and strings were chosen to exercise every panel, so Don judges it the way it would judge a dropper.",
      bannerBodyPacked: "Every panel below is real Don output, captured once on this file. Nothing runs in your browser and nothing on this page was typed by hand. This file is the VMProtect test sample from the screenshot set: static analysis only, it was never run. Its own PDB path is shown with the user name redacted.",
      shownRows: "Showing %n% of %t% rows",
      pickTitle: "Files in this demo",
      pickBody: "The replica ships two analysed files. In the real app this is your Open File dialog and the Recent list.",
      pickClose: "Close",
      aboutTitle: "What this demo is",
      aboutBody1: "A clickable replica of Don's window, built from one real analysis run per file. The sidebar, the tabs, the panels and the numbers come from the app's own JSON output.",
      aboutBody2: "The files: a synthetic PE written for this page (benign code, imports and strings chosen to light up every panel), and the VMProtect test sample used in the screenshots. Neither is malware and neither was ever executed.",
      aboutBody3: "Nothing here executes, uploads or calls an API. The VirusTotal panel is the one real hash lookup already made on the VMProtect sample, stored as text.",
      aboutClose: "Close",
      kindSynthetic: "synthetic demo file",
      kindPacked: "packed sample",
      showing: "showing",
      of: "of",
      modules: {
        summary: "Summary", structure: "Structure", code: "Code", data: "Data",
        runtime: "Runtime", views: "Views", virustotal: "VirusTotal", cli: "CLI"
      },
      tabs: {
        overview: "Overview", behavior: "Behavior", mitre: "MITRE ATT&CK", anomalies: "Anomalies",
        profile: "Profile", sections: "Sections", imports: "Imports", resources: "Resources",
        compiler: "Compiler", packers: "Packers", advanced: "Advanced",
        functions: "Functions", pseudo: "Pseudo-C", apis: "Interesting APIs", crypto: "Crypto",
        hex: "Hex", reverse: "Reverse engineering",
        strings: "Strings", network: "Network IOCs", rules: "Rules", capa: "Capa",
        handoff: "VM hand-off", views: "Views", lookup: "VirusTotal"
      },
      copy: "copy",
      copied: "copied",
      cliIntro: "every Don command. Click copy, then paste it into a terminal."
    },
    ru: {
      site: "На сайт",
      triage: "Триаж",
      openfile: "Открыть файл",
      about: "Об этой демонстрации",
      star: "Звезда на GitHub",
      lang: "Язык",
      everyPage: "все страницы группы",
      statusRight: "только статический анализ: файл никогда не запускается",
      bannerTitle: "Перед вами копия окна Don.",
      bannerBody: "Каждая панель ниже это настоящий вывод Don, снятый один раз на этом файле. В браузере ничего не выполняется, и ни одна строка здесь не набрана вручную. Образец это синтетический PE, написанный для этой демонстрации: его импорты и строки подобраны так, чтобы задействовать все панели, поэтому Don судит его как судил бы дроппер.",
      bannerBodyPacked: "Каждая панель ниже это настоящий вывод Don, снятый один раз на этом файле. В браузере ничего не выполняется, и ни одна строка здесь не набрана вручную. Это тестовый образец VMProtect из набора скриншотов: только статический анализ, он никогда не запускался. Его собственный PDB-путь показан с заменой имени пользователя.",
      shownRows: "Показано %n% из %t% строк",
      pickTitle: "Файлы в этой демонстрации",
      pickBody: "В копии два проанализированных файла. В настоящем приложении это диалог открытия файла и список недавних.",
      pickClose: "Закрыть",
      aboutTitle: "Что это за демонстрация",
      aboutBody1: "Кликабельная копия окна Don, собранная из одного настоящего прогона анализа на каждый файл. Боковая панель, вкладки, панели и числа берутся из собственного JSON приложения.",
      aboutBody2: "Файлы: синтетический PE, написанный для этой страницы (безвредный код, импорты и строки подобраны так, чтобы зажечь все панели), и тестовый образец VMProtect из скриншотов. Ни один не является вредоносным и ни один никогда не запускался.",
      aboutBody3: "Здесь ничего не выполняется, не загружается и не вызывает API. Панель VirusTotal это один настоящий запрос по хешу, уже сделанный для образца VMProtect и сохранённый как текст.",
      aboutClose: "Закрыть",
      kindSynthetic: "синтетический образец",
      kindPacked: "упакованный образец",
      showing: "показано",
      of: "из",
      modules: {
        summary: "Сводка", structure: "Структура", code: "Код", data: "Данные",
        runtime: "Среда", views: "Виды", virustotal: "VirusTotal", cli: "CLI"
      },
      tabs: {
        overview: "Обзор", behavior: "Поведение", mitre: "MITRE ATT&CK", anomalies: "Аномалии",
        profile: "Профиль", sections: "Секции", imports: "Импорты", resources: "Ресурсы",
        compiler: "Компилятор", packers: "Упаковщики", advanced: "Дополнительно",
        functions: "Функции", pseudo: "Псевдо-C", apis: "Интересные API", crypto: "Крипто",
        hex: "Hex", reverse: "Реверс",
        strings: "Строки", network: "Сетевые IOC", rules: "Правила", capa: "Capa",
        handoff: "Передача в VM", views: "Виды", lookup: "VirusTotal"
      },
      copy: "копия",
      copied: "скопировано",
      cliIntro: "все команды Don. Нажмите копию и вставьте в терминал."
    }
  };

  var titles = {
    ru: {
      "PE Header": "Заголовок PE",
      "Why this verdict": "Почему такой вердикт",
      "Detected Packers": "Найденные упаковщики",
      "Top MITRE techniques": "Главные техники MITRE",
      "Network IOCs": "Сетевые IOC",
      "Interesting Strings": "Интересные строки",
      "Interesting APIs": "Интересные API",
      "Hashes": "Хеши",
      "Behaviour patterns": "Модели поведения",
      "Type guesses": "Предположения о типе",
      "Capability score": "Оценка возможностей",
      "Techniques from imports": "Техники по импортам",
      "From behaviour": "По поведению",
      "PE anomalies": "Аномалии PE",
      "Profile": "Профиль",
      "Structure facts": "Факты о структуре",
      "Findings": "Находки",
      "Not attempted": "Не выполнялось",
      "Sections": "Секции",
      "Section hashes (SHA-256 of raw bytes)": "Хеши секций (SHA-256 сырых байт)",
      "High-entropy regions": "Области высокой энтропии",
      "Imports by DLL": "Импорты по DLL",
      "Delay-load imports": "Отложенные импорты",
      "Import bindings": "Привязки импортов",
      "Resources": "Ресурсы",
      "Version info": "Сведения о версии",
      "Manifest": "Манифест",
      "Compiler and language": "Компилятор и язык",
      "Detect It Easy": "Detect It Easy",
      "Rich header": "Заголовок Rich",
      "Protector detected": "Найден протектор",
      "Stub section analysis": "Анализ секции-заглушки",
      "Decode-key candidates": "Кандидаты в ключи",
      "Decode preview (static)": "Предпросмотр декодирования (статически)",
      "Detect It Easy database": "База Detect It Easy",
      "Load Config": "Load Config",
      "TLS callbacks": "TLS-колбэки",
      "Relocations": "Релокации",
      "Authenticode": "Authenticode",
      "PDB": "PDB",
      "Exceptions": "Исключения",
      "Functions": "Функции",
      "Pseudo-C": "Псевдо-C",
      "don functions (text)": "don functions (текст)",
      "Pseudo-C with structure recovery": "Псевдо-C с восстановлением структур",
      "Entry point disassembly": "Дизассемблер точки входа",
      "Interesting APIs by capability": "Интересные API по возможностям",
      "Crypto and encoding": "Крипто и кодирование",
      "Hex view - first 1024 bytes of the file": "Hex-вид - первые 1024 байта файла",
      "Direct-call graph": "Граф прямых вызовов",
      "Dead code": "Мёртвый код",
      "Switch tables": "Таблицы переходов",
      "Strings": "Строки",
      "Stack strings": "Строки на стеке",
      "URLs": "URL",
      "IP addresses": "IP-адреса",
      "Domains": "Домены",
      "Emails": "Почты",
      "Endpoints by region": "Точки по регионам",
      "Registry keys": "Ключи реестра",
      "File paths": "Пути к файлам",
      "Mutexes": "Мьютексы",
      "User agents": "User agent",
      "Commands": "Команды",
      "Base64 blobs": "Base64-блоки",
      "Signature rules that fired": "Сработавшие правила",
      "Signature rules": "Правила сигнатур",
      "capa rules": "Правила capa",
      "capa matches": "Совпадения capa",
      "VM hand-off package": "Пакет передачи в VM",
      "don <file> graph": "don <file> graph",
      "Basic blocks": "Базовые блоки",
      "Cross-references": "Перекрёстные ссылки",
      "VirusTotal": "VirusTotal",
      "Lookup": "Запрос",
      "Details": "Детали",
      "Tags": "Теги",
      "Vendor verdicts": "Вердикты движков"
    }
  };

  var cols = {
    ru: {
      name: "имя", vaddr: "vaddr", vsize: "vsize", raw_off: "raw_off", raw_size: "raw_size",
      flag: "флаг", entropy: "энтропия", start: "начало", end: "конец", peak: "пик", section: "секция",
      dll: "dll", function: "функция", iat_rva: "iat_rva", ilt_rva: "ilt_rva", stamp: "метка",
      entries: "записей", differing: "различий", type: "тип", language: "язык", size: "размер",
      toolchain: "тулчейн", confidence: "уверенность", evidence: "доказательства",
      address: "адрес", blocks: "блоков", insns: "инструкций", category: "категория", why: "почему",
      algo: "алгоритм", kind: "вид", offset: "смещение", detail: "детали", encoding: "кодировка",
      text: "текст", value: "значение", family: "семейство", regions: "регионы", rule: "правило",
      severity: "важность", weight: "вес", description: "описание", namespace: "пространство",
      scope: "область", insns2: "инструкций", successors: "переходы", from: "от", to: "к",
      vendor: "движок", verdict: "вердикт", subject: "subject", issuer: "issuer", algorithm: "алгоритм",
      version: "версия", operation: "операция", note: "примечание", raw_size2: "raw_size", sha256: "sha256",
      targets: "цели", count: "кол-во", key: "ключ", blocks2: "блоков", insns3: "инструкций"
    }
  };

  function t(key) { return (strings[state.lang] && strings[state.lang][key]) || strings.en[key] || key; }
  function T(title) {
    if (state.lang === "ru" && titles.ru[title]) return titles.ru[title];
    return title;
  }
  cols.ru.finding = "проверка";
  cols.ru.state = "состояние";
  cols.ru.evidence = "признак";
  cols.ru.method = "метод";
  cols.ru.address = "адрес";
  cols.ru.section = "секция";
  cols.ru.flags = "флаги";
  function C(col) {
    if (state.lang === "ru" && cols.ru[col]) return cols.ru[col];
    return col;
  }

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function sample() {
    for (var i = 0; i < D.samples.length; i++) if (D.samples[i].id === state.sample) return D.samples[i];
    return D.samples[0];
  }

  function moduleOf(s, id) {
    for (var i = 0; i < s.modules.length; i++) if (s.modules[i].id === id) return s.modules[i];
    return s.modules[0];
  }

  function tabOf(m, id) {
    for (var i = 0; i < m.tabs.length; i++) if (m.tabs[i].id === id) return m.tabs[i];
    return m.tabs[0];
  }

  function railKeys() {
    return { summary: "S", structure: "S", code: "C", data: "D", runtime: "R", views: "V", virustotal: "V" };
  }

  function renderRail() {
    var s = sample();
    var keys = railKeys();
    var html = '<div class="rail-brand"><span class="brand-mark">D</span>Don</div>';
    s.modules.forEach(function (m) {
      var active = m.id === state.module ? " is-active" : "";
      html += '<button class="rail-item' + active + '" data-module="' + m.id + '">' +
        '<span class="rail-key">' + (keys[m.id] || "?") + "</span>" + esc(t("modules")[m.id] || m.id) + "</button>";
    });
    var cliActive = state.module === "cli" ? " is-active" : "";
    html += '<button class="rail-item' + cliActive + '" data-module="cli">' +
      '<span class="rail-key">C</span>' + esc(t("modules").cli || "CLI") + "</button>";
    html += '<button class="rail-item" data-action="site" style="margin-top:14px">' +
      '<span class="rail-key">&#8592;</span>' + esc(t("site")) + "</button>";
    document.getElementById("rail").innerHTML = html;
  }

  function currentModule(s) {
    if (state.module === "cli") return { id: "cli", tabs: [{ id: "commands", panels: [] }] };
    return moduleOf(s, state.module);
  }

  function renderTabs() {
    var s = sample();
    var m = currentModule(s);
    var html = '<div class="tabs-head">' + esc(t("modules")[m.id] || m.id) +
      ' <span class="tabs-count">' + m.tabs.length + "</span></div>" +
      '<div class="tabs-sub">' + esc(t("everyPage")) + "</div>";
    m.tabs.forEach(function (tab) {
      var active = tab.id === state.tab ? " is-active" : "";
      html += '<button class="tab' + active + '" data-tab="' + tab.id + '">' + esc(t("tabs")[tab.id] || (tab.id === "commands" ? "CLI" : tab.id)) + "</button>";
    });
    document.getElementById("tabs").innerHTML = html;
  }

  function renderTop() {
    var s = sample();
    var el = document.getElementById("top");
    el.innerHTML =
      '<div class="brand"><span class="brand-mark">D</span>Don<span class="brand-ver">demo</span></div>' +
      '<div class="topbar-file">' + esc(s.path) + "</div>" +
      '<div class="topbar-right">' +
      '<span class="pill ' + s.verdictPill.tone + '">' + esc(s.verdictPill.label) + "</span>" +
      '<span class="pill ' + s.apiPill.tone + '">' + esc(s.apiPill.label) + "</span>" +
      '<button class="tbtn" data-action="triage">' + esc(t("triage")) + "</button>" +
      '<button class="tbtn" data-action="openfile">' + esc(t("openfile")) + "</button>" +
      '<button class="tbtn accent" data-action="about">' + esc(t("about")) + "</button>" +
      '<span class="langswitch">' +
      '<button data-lang="en" class="' + (state.lang === "en" ? "is-active" : "") + '">EN</button>' +
      '<button data-lang="ru" class="' + (state.lang === "ru" ? "is-active" : "") + '">RU</button>' +
      "</span>" +
      '<span class="pill ghost ' + s.statusPill.tone + '">' + esc(s.statusPill.label) + "</span>" +
      "</div>";
  }

  function renderStatus() {
    var s = sample();
    document.getElementById("status").innerHTML =
      '<span class="left">' + esc(s.path) + "  " + s.sizeBytes + " bytes  " + esc(s.arch) + "</span>" +
      '<span class="right">' + esc(t("statusRight")) + "</span>";
  }

  function panelHtml(p) {
    var title = p.t ? T(p.t) : "";
    var head = title ? '<div class="card-head"><span class="card-icon">' + esc(p.icon || "•") + "</span>" +
      '<span class="card-title">' + esc(title) + "</span>" +
      (p.badge !== undefined ? '<span class="card-badge">' + esc(p.badge) + "</span>" : "") + "</div>" : "";
    var note = p.note ? '<p class="card-note">' + esc(p.note) + "</p>" : "";
    var body = "";

    if (p.k === "tiles") {
      body = '<div class="tiles">' + p.items.map(function (i) {
        return '<div class="tile"><div class="tile-icon">' + esc(i.icon) + "</div><div>" +
          '<div class="tile-label">' + esc(i.label) + "</div>" +
          '<div class="tile-value">' + esc(i.value) + "</div>" +
          '<div class="tile-sub">' + esc(i.sub || "") + "</div></div></div>";
      }).join("") + "</div>";
      return body;
    }
    if (p.k === "grid2" || p.k === "grid3") {
      var gn = p.k === "grid2" ? 2 : 3;
      if (p.items.length < gn) gn = p.items.length;
      var gb = [], gl = [];
      for (var gi = 0; gi < gn; gi++) { gb.push(""); gl.push(0); }
      p.items.forEach(function (c) {
        var low = 0;
        for (var gk = 1; gk < gn; gk++) if (gl[gk] < gl[low]) low = gk;
        gb[low] += '<div class="card">' + panelInner(c) + "</div>";
        gl[low] += panelWeight(c);
      });
      return '<div class="cols" data-n="' + gn + '">' + gb.map(function (c) {
        return '<div class="col">' + c + "</div>";
      }).join("") + "</div>";
      var cls = p.k === "grid2" ? "grid cols2" : "grid three";
      return '<div class="' + cls + '">' + p.items.map(function (c) {
        return '<div class="card">' + panelInner(c) + "</div>";
      }).join("") + "</div>";
    }
    if (p.k === "kv") {
      body = '<dl class="kv">' + p.rows.map(function (r) {
        var v = String(r[1] == null ? "" : r[1]);
        var multi = v.indexOf("\n") >= 0;
        return "<dt>" + esc(r[0]) + "</dt><dd class='" + (r[2] || "") + (multi ? " multiline" : "") + "'>" + esc(v) + "</dd>";
      }).join("") + "</dl>";
    } else if (p.k === "table") {
      var cap = 200;
      var total = parseInt(p.badge, 10);
      if (isNaN(total) || total < p.rows.length) total = p.rows.length;
      var shown = p.rows.length > cap ? p.rows.slice(0, cap) : p.rows;
      body = '<table class="dt"><thead><tr>' + p.cols.map(function (c) {
        return "<th>" + esc(C(c)) + "</th>";
      }).join("") + "</tr></thead><tbody>" + shown.map(function (r) {
        return "<tr>" + r.map(function (cell) {
          if (cell && typeof cell === "object") return '<td class="' + (cell.tone || "") + '">' + esc(cell.v) + "</td>";
          return "<td>" + esc(cell) + "</td>";
        }).join("") + "</tr>";
      }).join("") + "</tbody></table>";
      if (total > shown.length) {
        body += '<div class="cap-note">' + esc(t("shownRows").replace("%n%", shown.length).replace("%t%", total)) + "</div>";
      }
    } else if (p.k === "bars") {
      body = '<table class="dt"><thead><tr>' + p.cols.map(function (c) {
        return "<th>" + esc(C(c)) + "</th>";
      }).join("") + "</tr></thead><tbody>" + p.rows.map(function (r) {
        var cells = r.cells.map(function (c) { return "<td>" + esc(c) + "</td>"; }).join("");
        return "<tr>" + cells + '<td><span class="bar ' + (r.bar ? r.bar.tone : "") +
          '" style="width:' + (r.bar ? Math.round(r.bar.pct * 0.55) : 0) + 'px"></span></td></tr>';
      }).join("") + "</tbody></table>";
    } else if (p.k === "list") {
      body = '<ul class="list">' + p.items.map(function (i) {
        var v = String(i.v == null ? "" : i.v);
        var multi = v.indexOf("\n") >= 0;
        return '<li class="' + (i.tone || "") + (multi ? " multiline" : "") + '">' + esc(v) + "</li>";
      }).join("") + "</ul>";
    } else if (p.k === "verdict") {
      var cls2 = "verdict " + (p.tone || "");
      body = '<div class="' + cls2 + '"><div class="verdict-head"><span class="card-icon">!</span>' +
        '<span class="card-title">' + esc(title) + '</span><span class="verdict-score">' + esc(p.score) + "</span></div>" +
        '<div class="verdict-level">' + esc(p.level) + "</div>" +
        p.lines.map(function (l) { return "<p>" + esc(l) + "</p>"; }).join("") +
        (p.chips && p.chips.length ? '<div class="chips">' + p.chips.map(function (c) {
          return '<span class="chip ' + (c[1] || "") + '">' + esc(c[0]) + "</span>";
        }).join("") + "</div>" : "") +
        (p.caveat ? '<p style="margin-top:6px;color:#7C8492">' + esc(p.caveat) + "</p>" : "") + "</div>";
      return body;
    } else if (p.k === "mitre") {
      body = p.items.map(function (i) {
        return '<div class="mitre-card"><div><span class="mitre-id">' + esc(i.id) + '</span>' +
          '<span class="mitre-name">' + esc(i.name) + "</span></div>" +
          '<ul class="mitre-apis">' + i.apis.slice(0, 6).map(function (a) {
            return "<li>" + esc(a) + "</li>";
          }).join("") + "</ul></div>";
      }).join("");
    } else if (p.k === "behaviour") {
      body = p.items.map(function (b) {
        return '<div class="behaviour-row"><div class="behaviour-head"><span class="chip violet">' + esc(b.category) + "</span>" +
          "<span>" + esc(b.name) + '</span><span class="card-badge" style="margin-left:auto">' + esc(b.confidence) + "</span></div>" +
          '<div class="behaviour-sub">' + esc((b.evidence || []).join("  ")) + "</div>" +
          (b.explanation ? '<div class="behaviour-sub" style="color:#6F7787">' + esc(b.explanation) + "</div>" : "") + "</div>";
      }).join("");
      if (!body) body = '<ul class="list"><li class="dim">none</li></ul>';
    } else if (p.k === "score") {
      body = '<div class="scoreline"><span class="chip">' + esc(p.level) + '</span>' +
        '<span class="scorebar"><span style="width:' + p.pct + '%"></span></span>' +
        '<span class="val">' + esc(p.score) + "</span></div>";
    } else if (p.k === "pre") {
      body = '<pre class="out' + (p.small ? " small" : "") + '">' + esc(p.text) + "</pre>";
    } else if (p.k === "note") {
      return '<p class="card-note">' + esc(p.text) + "</p>";
    }

    return head + note + body;
  }

  function panelInner(p) {
    return panelHtml(p);
  }

  function cliPanel() {
    var html = '<p class="card-note">' + esc(t("cliIntro")) + " " + D.cliCount + " commands.</p>";
    D.cli.forEach(function (g) {
      html += '<div class="group-title">' + esc(g.name) + "</div>";
      html += g.rows.map(function (r) {
        return '<div class="clirow"><button class="copybtn" data-copy="' + esc(r.cmd) + '">' + esc(t("copy")) + "</button>" +
          '<div><span class="cli-cmd">' + esc(r.cmd) + "</span><span class=\"cli-desc\">" + esc(r.desc) + "</span></div></div>";
      }).join("");
    });
    return '<div class="card">' + html + "</div>";
  }

  function panelWeight(p) {
    if (p.k === "kv") return 2 + p.rows.length;
    if (p.k === "list") return 2 + p.items.length;
    if (p.k === "table") return 3 + p.rows.length * 1.5;
    if (p.k === "verdict") return 9;
    if (p.k === "mitre") return 7;
    if (p.k === "pre") return 12;
    if (p.k === "note") return 3;
    return 6;
  }

  function markScrollers() {
    var els = document.querySelectorAll("#main .kv, #main .list, #main .dt, #main pre");
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (el.scrollHeight > el.clientHeight + 2) el.classList.add("is-capped");
      else el.classList.remove("is-capped");
    }
  }

  function rebalance() {
    var box = document.querySelector("#main .cols");
    if (!box) return;
    var cols = box.querySelectorAll(".col");
    var cards = [];
    for (var c = 0; c < cols.length; c++) {
      var kids = cols[c].children;
      for (var k = 0; k < kids.length; k++) cards.push(kids[k]);
    }
    if (cards.length < 2 || cols.length < 2) return;
    var hs = cards.map(function (el) { return el.offsetHeight + 10; });
    function deal(n) {
      var buckets = [], loads = [];
      for (var j = 0; j < n; j++) { buckets.push([]); loads.push(0); }
      var order = cards.map(function (el, idx) { return idx; });
      order.sort(function (a, b) { return hs[b] - hs[a]; });
      order.forEach(function (idx) {
        var low = 0;
        for (var q = 1; q < n; q++) if (loads[q] < loads[low]) low = q;
        buckets[low].push(cards[idx]);
        loads[low] += hs[idx];
      });
      buckets.forEach(function (b) {
        b.sort(function (x, y) { return cards.indexOf(x) - cards.indexOf(y); });
      });
      return { buckets: buckets, max: Math.max.apply(null, loads), spread: Math.max.apply(null, loads) - Math.min.apply(null, loads) };
    }
    var narrow = window.innerWidth < 760;
    var best = null;
    (narrow ? [1] : [3, 2, 1]).forEach(function (n) {
      if (n > cards.length) return;
      var d = deal(n);
      var score = d.max > 1100 ? 10000 + d.max : d.spread;
      if (!best || score < best.score) best = { n: n, d: d, score: score };
    });
    if (!best) return;
    box.setAttribute("data-n", best.n);
    while (box.children.length > best.n) box.removeChild(box.lastChild);
    while (box.children.length < best.n) {
      var div = document.createElement("div");
      div.className = "col";
      box.appendChild(div);
    }
    var outCols = box.children;
    for (var j2 = 0; j2 < best.n; j2++) {
      var col = outCols[j2];
      while (col.firstChild) col.removeChild(col.firstChild);
      best.d.buckets[j2].forEach(function (el) { col.appendChild(el); });
    }
  }

  function renderMain() {
    var s = sample();
    var m = moduleOf(s, state.module);
    var tab = tabOf(m, state.tab);
    var banner = '<div class="demo-note"><div><b>' + esc(t("bannerTitle")) + "</b> " +
      esc(s.kind === "synthetic" ? t("bannerBody") : t("bannerBodyPacked")) + "</div></div>";
    var html = banner;
    if (state.module === "cli") {
      html += cliPanel();
    } else {
      var leaves = [];
      var strips = [];
      tab.panels.forEach(function (p) {
        if (p.k === "tiles") strips.push(p);
        else if (p.k === "grid2" || p.k === "grid3") p.items.forEach(function (c) { leaves.push(c); });
        else leaves.push(p);
      });
      leaves = leaves.filter(function (p) {
        if (p.k === "list" && !(p.items && p.items.length)) return false;
        if (p.k === "table" && !(p.rows && p.rows.length)) return false;
        if (p.k === "kv" && !(p.rows && p.rows.length)) return false;
        if (p.k === "note" && !p.text) return false;
        return true;
      });
      html += strips.map(panelHtml).join("");
      var heavy = leaves.some(function (p) { return p.k === "table" && p.rows && p.rows.length >= 40; });
      if (heavy && leaves.length <= 3) {
        html += leaves.map(function (p) {
          return '<div class="card">' + panelInner(p) + "</div>";
        }).join("");
      } else if (leaves.length === 1) {
        html += leaves[0].k === "verdict" ? panelInner(leaves[0])
          : '<div class="card">' + panelInner(leaves[0]) + "</div>";
      } else if (leaves.length) {
        var ncol = leaves.length >= 3 ? 3 : leaves.length;
        var buckets = [], loads = [];
        for (var ci = 0; ci < ncol; ci++) { buckets.push(""); loads.push(0); }
        leaves.forEach(function (p) {
          var card = p.k === "verdict" ? panelInner(p) : '<div class="card">' + panelInner(p) + "</div>";
          var low = 0;
          for (var k = 1; k < ncol; k++) if (loads[k] < loads[low]) low = k;
          buckets[low] += card;
          loads[low] += panelWeight(p);
        });
        html += '<div class="cols" data-n="' + ncol + '">' + buckets.map(function (c) {
          return '<div class="col">' + c + "</div>";
        }).join("") + "</div>";
      }
    }
    document.getElementById("main").innerHTML = html;
    document.getElementById("main").scrollTop = 0;
    rebalance();
    markScrollers();
  }

  function moduleList(s) {
    var list = s.modules.map(function (m) { return m.id; });
    list.push("cli");
    return list;
  }

  function tabsFor(s, mod) {
    if (mod === "cli") return ["commands"];
    var m = moduleOf(s, mod);
    return m.tabs.map(function (x) { return x.id; });
  }

  function go(sampleId, mod, tab) {
    var s = D.samples[0];
    for (var i = 0; i < D.samples.length; i++) if (D.samples[i].id === sampleId) s = D.samples[i];
    state.sample = s.id;
    if (moduleList(s).indexOf(mod) < 0) mod = "summary";
    state.module = mod;
    var tabs = tabsFor(s, mod);
    state.tab = tabs.indexOf(tab) >= 0 ? tab : tabs[0];
    history.replaceState(null, "", "#/" + state.sample + "/" + state.module + "/" + state.tab);
    render();
  }

  function parseHash() {
    var h = (location.hash || "").replace(/^#\/?/, "");
    var parts = h.split("/");
    if (parts.length >= 1 && parts[0]) state.sample = parts[0];
    if (parts.length >= 2 && parts[1]) state.module = parts[1];
    if (parts.length >= 3 && parts[2]) state.tab = parts[2];
  }

  function render() {
    renderTop();
    renderRail();
    renderTabs();
    renderMain();
    renderStatus();
    document.documentElement.lang = state.lang;
  }

  function modal(title, body, extra) {
    var back = document.getElementById("modal");
    back.innerHTML = '<div class="modal"><h3>' + esc(title) + "</h3>" + body + extra +
      '<button class="tbtn modal-close" data-action="close">' + esc(t("pickClose")) + "</button></div>";
    back.classList.add("open");
  }

  function openFileModal() {
    var body = "<p>" + esc(t("pickBody")) + "</p>";
    D.samples.forEach(function (s) {
      body += '<button class="filepick' + (s.id === state.sample ? " is-active" : "") + '" data-pick="' + s.id + '">' +
        '<div class="fn">' + esc(s.name) + "</div>" +
        '<div class="fm">' + s.sizeBytes + " bytes  |  " + esc(s.arch) + "  |  " +
        esc(s.kind === "synthetic" ? t("kindSynthetic") : t("kindPacked")) + "</div></button>";
    });
    modal(t("pickTitle"), body, "");
  }

  function aboutModal() {
    modal(t("aboutTitle"), "<p>" + esc(t("aboutBody1")) + "</p><p>" + esc(t("aboutBody2")) +
      "</p><p>" + esc(t("aboutBody3")) + "</p>", "");
  }

  function applyLang(lang) {
    state.lang = lang === "ru" ? "ru" : "en";
    try { localStorage.setItem("don-site-lang", state.lang); } catch (e) {}
    render();
  }

  function initialLang() {
    var asked = new URLSearchParams(location.search).get("lang");
    if (asked === "en" || asked === "ru") return asked;
    try {
      var saved = localStorage.getItem("don-site-lang");
      if (saved === "en" || saved === "ru") return saved;
    } catch (e) {}
    var nav = (navigator.language || "en").toLowerCase();
    return nav.indexOf("ru") === 0 ? "ru" : "en";
  }

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest ? ev.target.closest("[data-module],[data-tab],[data-action],[data-pick],[data-lang],[data-copy]") : null;
    if (!el) return;
    if (el.hasAttribute("data-module")) { go(state.sample, el.getAttribute("data-module"), ""); return; }
    if (el.hasAttribute("data-tab")) { go(state.sample, state.module, el.getAttribute("data-tab")); return; }
    if (el.hasAttribute("data-pick")) {
      document.getElementById("modal").classList.remove("open");
      go(el.getAttribute("data-pick"), "summary", "overview");
      return;
    }
    if (el.hasAttribute("data-lang")) { applyLang(el.getAttribute("data-lang")); return; }
    if (el.hasAttribute("data-copy")) {
      var txt = el.getAttribute("data-copy");
      if (navigator.clipboard) navigator.clipboard.writeText("don " + txt);
      var old = el.textContent;
      el.textContent = t("copied");
      setTimeout(function () { el.textContent = old; }, 900);
      return;
    }
    var action = el.getAttribute("data-action");
    if (action === "openfile") { openFileModal(); }
    else if (action === "about") { aboutModal(); }
    else if (action === "close") { document.getElementById("modal").classList.remove("open"); }
    else if (action === "triage") { go(state.sample, "summary", "overview"); }
    else if (action === "site") { location.href = "index.html"; }
  });

  document.getElementById("modal").addEventListener("click", function (ev) {
    if (ev.target.id === "modal") ev.target.classList.remove("open");
  });

  window.addEventListener("hashchange", function () {
    parseHash();
    render();
  });

  state.lang = initialLang();
  parseHash();
  go(state.sample, state.module, state.tab);
})();
