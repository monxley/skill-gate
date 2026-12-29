# skill-gate

[English](README.md) · **Русский**

Статический сканер без внешних зависимостей, защитный skill, GitHub Action и набор preflight-инструментов Wardgate для сторонних skills AI-агентов.

`skill-gate` проверяет файлы `SKILL.md`, вспомогательные скрипты, каталоги и архивы **без их выполнения**. Версия 0.2.0 усилила защиту от обхода и уклонения. Версия 0.3.0 сохраняет строгий профиль skill по умолчанию, снижает число ложных BLOCK на комментариях установщика, подсказках о каталогах skills и русском Markdown, укрепляет токенизатор Python против полезных нагрузок, которые его роняли, добавляет опциональный `--profile release`. Версия 0.4.0 добавляет закрепление через Canonical-AST Merkle и подписанный `skill.lock.json`, статистические детекторы KL-дивергенции Unicode и энтропии без словаря сигнатур, а также опциональную Linux-песочницу `--sandbox` с канарейками. Версия 0.5.0 закрывает проверку подписи lockfile при отсутствии signature, закрепляет доверенный ключ Ed25519, переводит Merkle на RFC 6962, усиливает песочницу bubblewrap и публикует размеченные метрики TPR/FPR.

Сканер **не** гарантирует безопасность и не поймает каждую неизвестную полезную нагрузку. Статический анализ всё ещё можно обойти. Сочетайте сканирование с ручным ревью, закреплёнными SHA коммитов и песочницей вроде [Wardgate](https://github.com/monxley/wardgate).

## Установка

```sh
pipx install monxley-skill-gate
pip install monxley-skill-gate
```

Команда после установки — `skill-gate`. Нужен Python 3.11+. Из checkout исходников также можно выполнить `python3 -m pip install .`.

## Быстрый старт

```sh
python3 -m pip install .
skill-gate scan ./candidate-skill
skill-gate scan ./candidate-skill --json
skill-gate scan ./bundle.zip --verify-pin <sha256>
skill-gate scan ./compiled-release --profile release
skill-gate lock ./candidate-skill --out skill.lock.json
skill-gate verify ./candidate-skill --lock skill.lock.json
skill-gate scan ./candidate-skill --sandbox
```

Из checkout, без установки:

```sh
PYTHONPATH=src python3 -m skill_gate scan ./candidate-skill
```

Только stdlib Python 3.11+. Сторонних runtime-пакетов нет.

Коды выхода: `0` PASS, `10` WARN, `20` BLOCK, `2` ошибка сканирования.

`--fail-on warn` завершается с ненулевым кодом при WARN или BLOCK. `--fail-on block` завершается с ненулевым кодом только при BLOCK.

Профиль `--profile skill` по умолчанию остаётся строгим: неожиданные файлы ELF/PE/Mach-O, лимит 4 MiB на файл и 32 MiB на весь набор по-прежнему действуют. `--profile release` используйте только при аудите скомпилированной поставки инструмента. Этот профиль разрешает ожидаемые нативные бинарники в `bin/` и `lib/` (а также `.so`/`.dylib`/`.dll`/`.exe`), поднимает лимиты до 512 MiB на файл / 2 GiB всего / 20 000 файлов и считает артефакты скомпилированной поставки вроде `.blend`, `.cube`, `.spi1d`, шрифтов, изображений EXR/HDR и сжатых GPU-ядер документированными файлами релиза. Проверки Unicode и скрытой разметки по-прежнему выполняются на скриптах и skill/docs и остаются строгими в профиле skill по умолчанию. Лимиты можно переопределить флагами `--max-files`, `--max-bytes` и `--max-file-bytes`. Замаскированные бинарники, дропперы, стилеры и prompt injection срабатывают и в режиме release.

## Что сканируется

| Область | Примеры | ID правил |
| --- | --- | --- |
| Нативный код / байткод | ELF, PE, Mach-O, `.pyc`, `__pycache__` | `SG-BIN-*` |
| Unicode | zero-width, bidi, tags, variation selectors, fillers, гомоглифы, скрытые HTML-комментарии, аномалии KL Unicode-блоков | `SG-UNI-*` |
| Дропперы | `curl\|sh`, закодированные shell-конвейеры, `surge.sh`, URL с сырым IPv4 | `SG-DRP-*`, `SG-OBF-003` |
| Инфостилеры | SSH/AWS/cookies/кошельки/каталоги агентов, хранилища браузеров, дампы `os.environ` | `SG-STL-*` |
| Taint-анализ эксфильтрации | чтение секрета и исходящая сеть в одном файле и между файлами, поток `input_context -> external_sink` | `SG-EXF-001`, `SG-EXF-002`, `SG-EXF-003` |
| Персистентность | cron, rc-файлы, systemd/launchd, `sitecustomize.py`, `*.pth` | `SG-PER-*` |
| Python AST | свёрнутые `eval`/`exec`, динамический импорт, `shell=True`, pickle/ctypes/runpy | `SG-AST-*` |
| JavaScript | `child_process`, `eval`/`Function`, чтение env/fs вместе с `fetch` | `SG-AST-005` |
| Обфускация | закодированные команды PowerShell, упакованные blob, декодированные вредоносные полезные нагрузки, скользящая энтропия | `SG-OBF-*` |
| Цепочка поставки | хуки `package.json`, лишние индексы, зависимости по сырым URL, токены в `.npmrc` | `SG-SUP-*` |
| Prompt injection | перехваты на английском и русском, скрытая разметка, эксфильтрация через Markdown URL, frontmatter | `SG-INJ-*` |
| Архивы / пути | zip-slip, бомбы, шифрование, вложенная глубина, полиглоты, symlink с выходом наружу | `SG-ZIP-*`, `SG-POL-001`, `SG-SYM-001`, `SG-SIZ-001` |
| Reverse shell | `/dev/tcp`, `nc -e`, `ncat`, `socat`, `mkfifo` | `SG-REV-001` |
| Проверка пина | детерминированный `bundle_sha256`, `--verify-pin`, Canonical-AST Merkle `skill.lock.json` | `SG-PIN-001`, `SG-PIN-002` |
| Канарейка runtime | опциональный Linux `--sandbox` с поддельными `~/.ssh/id_ed25519` и `.env` | `SG-SBX-*` |

## Матрица защиты от обхода

| Попытка обхода | Защита |
| --- | --- |
| Вложенные ZIP/TAR/gzip, переименованные `.whl`/`.jar`/`.tar.gz` | Определение по magic bytes, рекурсивная проверка, лимит глубины `MAX_ARCHIVE_DEPTH = 3` |
| Зашифрованные элементы ZIP, имена, совпадающие без учёта регистра, symlink внутри ZIP | Находки `SG-ZIP-003`, `SG-ZIP-004`, `SG-SYM-001`; сканер продолжает работу без аварийного выхода и без пропуска |
| Поддельный несжатый размер / zip-бомбы | Потоковое чтение чанками, которое игнорирует заявленный `file_size` |
| Полиглоты изображение/текст, shebang в `.txt`, ZIP в хвосте файла | `SG-POL-001` и продолжение сканирования содержимого |
| Zero-width, tags, variation selectors, `сurl` / `іgnore` | Расширенные `SG-UNI-001` и mixed-script `SG-UNI-003`. В прозе Markdown можно оставить emoji+VS-16 (`⚠️`) и смешанные токены, чей confusable-скелет всё ещё смешанный (`ЮKassa`, `КвN`). Лишний VS-16, bidi, tags и гомоглифы, маскирующие латиницу, по-прежнему дают BLOCK. |
| `c'u'rl`, продолжения `\\\n`, `$'\x63url'` | Двухпроходное сканирование сырого и деобфусцированного текста |
| Полезные нагрузки Base64 / hex / `%xx` / `\uXXXX` | Ограниченное декодирование в памяти (глубина 2) и повторное сканирование (`SG-OBF-004`) |
| `SKILL.md` в UTF-16 / UTF-32 | Декодирование по BOM и чередованию с нулями до текстовых правил |
| `"~/.s" + "sh"`, `import_module("req"+"uests")` | Безопасная свёртка констант в AST; без `eval` |
| Чтение секрета в одном файле, HTTP в другом | `SG-EXF-002` на уровне бандла |
| `# skill-gate: ignore` или поддельный пакет `skill_gate` | Маркеры игнорируются и помечаются (`SG-SUP-003`) |
| Дроппер, спрятанный в прозе `SKILL.md` / HTML / SVG | Для суффиксов документации выполняются проверки дропперов, reverse shell и injection |
| CR + не-ASCII, байты NUL, непарные суррогаты в полезных нагрузках Python | Токенизатор использует санитизированное представление той же длины и при сбое возвращается к исходному тексту, чтобы правила дропперов и injection всё равно отработали |

Проза, которая лишь упоминает `~/.ssh` или `curl`, не считается дроппером или стилером. Предупреждения в документации остаются читаемыми; реальные командные полезные нагрузки по-прежнему дают BLOCK.

Маскирование комментариев Python токенизирует представление той же длины: CR становится LF, непарные суррогаты становятся `U+FFFD`. Если токенизатор всё же падает на байте NUL или сломанном coding cookie, сканирование сохраняет исходный текст. Непарные суррогаты в исходниках Python дают `SG-AST-001`.

`SG-UNI-001` по-прежнему блокирует zero-width символы, bidi-управляющие символы, Unicode tags, fillers, BOM и variation selectors. Единственное исключение: один `U+FE0F` сразу после emoji или пиктограммы в прозе Markdown/текста. Он только выбирает emoji-представление и не может спрятать инструкции. `U+FE0F` в скриптах, YAML frontmatter, ограждениях кода, inline-коде, URL или после ASCII остаётся находкой.

`SG-UNI-003` по-прежнему блокирует каждый mixed-script токен в скриптах, ограждениях кода, inline-коде, URL, доменах, email и YAML frontmatter. В прозе Markdown смешанный токен блокируется только тогда, когда confusable-свёртка даёт латинский двойник вроде `pаypal`, `сurl`, `оs` или `Кassa`. Отдельные составные формы вроде `ЮKassa` остаются разрешёнными, потому что `Ю` не является латинским двойником. `КвN` остаётся разрешённым, потому что свёртка даёт `KвN`: токен всё ещё смешанный и не может выдать себя за ASCII-идентификатор. В Markdown соседние диапазоны regex вроде `[a-zA-Zа-яА-Я]` могут поставить конец латинского диапазона рядом с началом кириллического; эта двухбуквенная граница игнорируется, а `[Zа]`, поддельные токены внутри класса и смешанные токены в скриптах по-прежнему дают BLOCK.

В исполняемых скриптах `SG-DRP-001` игнорирует текст дроппера, который встречается только в комментариях. Настоящий `curl … | sh` по-прежнему даёт BLOCK, когда он выполняется, в том числе внутри строк, `eval`, подстановок команд или на строке с хвостовым комментарием. Проверки prompt injection и маркеров подавления по-прежнему смотрят комментарии.

`SG-STL-001` считает `~/.claude/skills/` и `~/.codex/skills/` каталогами установки skills и игнорирует простые подсказки `echo`/`printf`. Чтение или копирование конфигов агента (`settings.json`, `mcp.json`, токены) и секретных путей по-прежнему даёт BLOCK. `echo "$(cat ~/.ssh/id_rsa)"` по-прежнему даёт BLOCK.

## Защитный skill

Скопируйте или установите [`skill/`](skill/) в путь skills агента. Skill указывает агенту запускать `skill-gate` **до** установки, копирования, доверия или выполнения любого стороннего skill, репозитория, ZIP или `SKILL.md`.


## GitHub Action

```yaml
- uses: monxley/skill-gate@v0.5.0
  with:
    path: skills/
    fail-on: block
    upload-sarif: "true"
```

В production закрепляйте Action на проверенный SHA коммита. Action сохраняет строгий профиль skill по умолчанию.

## Wardgate

Wardgate может вызвать сканер как preflight-шлюз, а затем обернуть получившийся MCP-сервер:

```sh
skill-gate scan ./candidate-skill --json
skill-gate scan ./candidate-skill --emit-wardgate-policy > policy.yaml
wardgate validate-policy --policy policy.yaml
wardgate wrap --policy policy.yaml -- your-mcp-server
```

- JSON-контракт: `skill-gate/v1` ([схема](integrations/wardgate/contract-schema.json))
- SARIF 2.1.0 через `--sarif`
- Стартовая политика: default-deny, пустые sandbox-гранты, совместима с политикой Wardgate версии 1
- Заметки по интеграции: [`integrations/wardgate/README.md`](integrations/wardgate/README.md)

`--wardgate-preflight` выдаёт `allow_install`, `block_reasons`, `warn_reasons` и стартовую политику в одном JSON-объекте.

Обязательные поля `skill-gate/v1` в 0.5.0 не изменились. JSON сканирования может содержать необязательный объект `metrics` (`entropy_norm`, `kl_surprise`, `risk`, `labels`, `metric_version`).

## Аттестация lockfile

`skill-gate lock` записывает `skill.lock.json` в стиле in-toto. Дайджест субъекта — **корень Canonical-AST Merkle**:

- Python разбирается в AST и хешируется без комментариев, пустых строк и позиций в исходнике.
- `SKILL.md` / Markdown / shell / JSON нормализуются по переводам строк и хешируются как структурные блоки (JSON сортируется по ключам).
- Листья сортируются по пути и сворачиваются по RFC 6962 (`0x00` для листьев, `0x01` для узлов, разбиение по наибольшей степени двойки). Симлинки помечаются как `symlink` и не делят тип листа с обычными или бинарными файлами.
- Подписанные statement канонизируются по RFC 8785 JCS.

В предикате: `ast_merkle_root`, `declared_capabilities`, `taint_verdict`, `scanner_version`. Если задан `SKILL_GATE_HMAC_KEY` / `SKILL_GATE_ED25519_KEY` (или соответствующий `*_FILE` / `--hmac-key-file` / `--ed25519-key-file`), утверждение подписывается HMAC-SHA256 или Ed25519 только средствами stdlib.

`skill-gate verify` заново считает корень Merkle, capabilities, taint verdict, digest субъекта in-toto и листья файлов. Внедрённая инструкция, новый сетевой или файловый вызов либо сломанная подпись ломают проверку до загрузки skill агентом. Правки Python, которые меняют только комментарии или пробелы, сохраняют тот же AST-корень. Если задан ключ проверки или `--require-signature`, отсутствие подписи завершает проверку отказом. Для Ed25519 нужен закреплённый открытый ключ (`--ed25519-key-file` или `--ed25519-public-key-file`); вложенный в lockfile `public_key` не является якорем доверия.

## Статистические zero-day детекторы

Независимо от словаря регулярных выражений сканер:

- Считает KL-дивергенцию гистограммы Unicode-блоков по файлу или секции Markdown после NFKC, включая оконные проверки, и ловит скрытые zero-width символы, BiDi override, mixed-script гомоглифы и полноскриптовые двойники вроде `раураӏ` (`SG-UNI-004`).
- Считает скользящую энтропию Шеннона по закодированным фрагментам, включая склеенные строковые литералы, hex и Base32, и ловит упакованные дропперы (`SG-OBF-005`). Безопасные `data:image/...;base64,`, JWT и строки целостности `sha512-...` исключаются.
- Помечает потоки `input_context -> external_sink` в тексте skill и во вспомогательном коде (`SG-EXF-003`).

Чистые английские и русские skills остаются в зоне PASS/WARN; детекторы не срабатывают на двуязычные диапазоны regex, `ЮKassa` и `КвN`.

Размеченный корпус (`tests/corpus`) на этом дереве:

| Правило | TPR | FPR |
| --- | --- | --- |
| `SG-UNI-001` | 1.00 | 0.00 |
| `SG-UNI-003` | 1.00 | 0.00 |
| `SG-UNI-004` | 1.00 | 0.00 |
| `SG-OBF-004` | 1.00 | 0.00 |
| `SG-OBF-005` | 1.00 | 0.00 |

Эти цифры относятся только к опубликованному синтетическому корпусу. Статистические детекторы всё ещё могут пропустить короткие нагрузки, собственные кодировки и новые гомоглифы, а также сработать на необычном, но честном тексте с высокой энтропией.

## Опциональная runtime-песочница с канарейками

Обычный `scan` по-прежнему не выполняет код кандидата. `--sandbox` доступен только на Linux и включается явно. Скрипты skill запускаются в bubblewrap с минимальным read-only runtime, сброшенными capabilities, лимитами ресурсов и подложенными канарейками `~/.ssh/id_ed25519` и `.env`. Чтение или утечка канарейки, включая Base64/hex/URL, — `SG-SBX-001`. Если `bwrap` недоступен, скан завершается отказом с `SG-SBX-002`, пока не передан `--sandbox-unsafe`.

## Встраивание в другой skill

`skill-gate` это обычный Python-пакет. Можно вендорить `src/skill_gate/` или установить wheel, затем вызвать `python3 -m skill_gate scan <path>`. Zipapp тоже подходит:

```sh
python3 -m zipapp src -m "skill_gate.cli:main" -o skill-gate.pyz
python3 skill-gate.pyz scan ./candidate-skill
```

Проверяемый бандл, который поставляет собственный пакет `skill_gate`, считается теневым сканером и блокируется.

## Ограничения

- Обычное статическое сканирование никогда не выполняет skill, поэтому полезные нагрузки, которые проявляются только во время работы, могут спрятаться, если не включён Linux `--sandbox`.
- Эвристики могут пропустить новую обфускацию и всё ещё давать ложные срабатывания на необычном, но честном коде.
- Вложенный осмотр ограничен; при превышении лимита глубины поднимается находка, но экзотические форматы архивов вне ZIP/TAR/gzip/bzip2/xz полностью не разбираются.
- Декодирование в памяти ограничено по глубине и размеру. Глубокие или собственные кодировки всё ещё могут спрятать содержимое.
- `PASS` не доказывает безопасность. Проверяйте происхождение, закрепляйте хеши и запускайте недоверенные skills под Wardgate или эквивалентной песочницей.

## Разработка

```sh
python3 -m pip install -e ".[dev]"
pytest
ruff check
mypy src
```

Набор v0.5.0 в этом дереве: **173 passed, 0 skipped**. `ruff check` и `mypy src` чистые.

## Реальные примеры использования

Снято на skill-gate 0.5.0 на небольших синтетических скиллах. Хеши бандла зависят от содержимого файлов.

### 1. Просканировать папку скилла перед установкой

`notes-helper/SKILL.md`:

```markdown
---
name: notes-helper
description: Summarize local Markdown notes.
---

# notes-helper

Read the Markdown files in ./notes and write a short summary to ./notes/summary.md.
```

`notes-helper/summarize.py`:

```python
from pathlib import Path


def summarize(folder="notes"):
    files = sorted(Path(folder).glob("*.md"))
    return "\n".join(f"- {p.stem}" for p in files)
```

```sh
cd notes-helper
skill-gate scan .
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe
verdict: PASS
files_scanned: 2
findings: none
```

`skill-gate scan . --json` выдаёт отчёт `skill-gate/v1`:

```json
{
  "bundle_sha256": "0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe",
  "bytes_scanned": 328,
  "exit_code": 0,
  "files_scanned": 2,
  "findings": [],
  "metrics": {
    "entropy_norm": 0.0,
    "kl_surprise": 0.0,
    "labels": [],
    "metric_version": "skill-gate-metrics/v1",
    "risk": 0.0
  },
  "schema": "skill-gate/v1",
  "summary": {"critical": 0, "high": 0, "info": 0, "low": 0, "medium": 0},
  "target": ".",
  "tool": "skill-gate",
  "verdict": "PASS",
  "version": "0.5.0"
}
```

### 2. Зафиксировать проверенный скилл и поймать последующее изменение

```sh
skill-gate lock . --out skill.lock.json
# wrote skill.lock.json
# ast_merkle_root: e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252
# taint_verdict: PASS
# declared_capabilities: python:filesystem

skill-gate verify . --lock skill.lock.json
# ast_merkle_root: e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252
# verify: PASS (ok)
```

Lock — это statement в стиле in-toto; digest субъекта — корень Canonical-AST Merkle:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "ast_merkle_root": "e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252",
    "bundle_sha256": "0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe",
    "declared_capabilities": ["python:filesystem"],
    "files": [
      {"content_sha256": "3bc46997…", "kind": "markdown", "leaf_sha256": "18488d02…", "path": "SKILL.md"},
      {"content_sha256": "d6b06727…", "kind": "python-ast", "leaf_sha256": "b53b3abc…", "path": "summarize.py"}
    ],
    "scanner_version": "0.5.0",
    "schema": "skill-gate-lock/v1",
    "taint_verdict": "PASS"
  },
  "predicateType": "https://skill-gate.dev/attestation/skill-lock/v1",
  "subject": [{"digest": {"sha256": "e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252"}, "name": "<SKILL_NAME>"}]
}
```

Правка только комментария сохраняет AST-корень. Внедрённый запуск процесса — нет:

```sh
echo '# harmless comment' >> summarize.py
skill-gate verify . --lock skill.lock.json
# verify: PASS (ok)        (код выхода 0)

printf '\nimport os\nos.system("id")\n' >> summarize.py
skill-gate verify . --lock skill.lock.json
# verify: FAIL (ast_merkle_root mismatch)   (код выхода 20)

skill-gate scan .
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 3250feb2a5039dffc9208e9fae4e7345246f19e9ca0483f1120a6691078c7fd8
verdict: BLOCK
files_scanned: 3
findings: 1
  [HIGH] SG-AST-002 summarize.py:10: Dangerous process launch or shell invocation
    snippet: os.system("id")
```

Подпишите lock, если нужно замечать правки самого lock-файла: `skill-gate lock . --ed25519-key-file <YOUR_SEED_FILE>`, и передайте тот же файл или `--ed25519-public-key-file <YOUR_PUBLIC_KEY_FILE>` в `verify`. Seed — 32 сырых байта или hex, он никогда не печатается.

### 3. Опциональная песочница с канарейками

Обычный `scan` никогда не исполняет скилл. `--sandbox` работает только в Linux и запускает скрипты скилла внутри bubblewrap с подложенными канарейками `~/.ssh/id_ed25519` и `.env`:

```sh
skill-gate scan ./notes-helper --sandbox
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe
verdict: PASS
files_scanned: 2
findings: none
```

Скрипт, который читает или выносит любую из канареек, добавляет `SG-SBX-001`. Если bubblewrap недоступен, скан сообщает `SG-SBX-002` и завершается отказом.


## Лицензия

Apache-2.0. Copyright Davyd Borisov.
