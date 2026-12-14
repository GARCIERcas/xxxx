# Project VI · Phase 1

Статический инспектор AMD64 PE32+ и обычных объектных файлов COFF. C++23 CLI вызывает Rust через C ABI; дизассемблер iced-x86 работает отдельно с сырыми байтами. Ни один входной файл не запускается и не загружается как библиотека.

## Сборка

**Linux x64:** CMake ≥ 3.25, Ninja, компилятор C17/C++23 (GCC или Clang), Rust stable ≥ 1.85 и Python ≥ 3.9 для тестов.

```sh
cmake -S . -B build/linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux --parallel
ctest --test-dir build/linux --output-on-failure
python3 tests/fixtures.py build/examples
./build/linux/ProjectVI analyze build/examples/sample.exe
./build/linux/ProjectVI analyze build/examples/sample.obj
./build/linux/ProjectVI disasm build/examples/code.bin 0x140001000
```

**Windows 11 x64:** установи Visual Studio 2022 Build Tools с Desktop development with C++ и Windows SDK, CMake, Ninja, rustup со stable toolchain и Python. Из **Developer PowerShell for VS 2022 с x64 target**:

```powershell
.\scripts\build-windows.ps1
python tests/fixtures.py build/examples
.\build\windows-x64\ProjectVI.exe analyze build/examples/sample.exe
.\build\windows-x64\ProjectVI.exe disasm build/examples/code.bin 0x140001000
```

Cargo использует закоммиченные lock-файлы. Первый запуск загружает зависимости из crates.io. В CI предусмотрены Linux (GCC и Clang), Windows x64 (MSVC) и отдельный Linux fuzz-прогон.

## Вход и выход

- `analyze PATH`: JSON с секциями, импортами (имя/ordinal), экспортами (alias и forwarder), базовыми релокациями и TLS для PE; для COFF — секции и релокации с именем символа. TLS VA выводятся как адреса, PE entry/export/relocation RVA как смещения от image base. Индексы секций COFF начинаются с 1.
- `disasm PATH [HEX_BASE_ADDRESS]`: файл **сырых байтов**, а не PE целиком. JSON содержит адрес, длину, байты, текст и признак корректности инструкции. База по умолчанию 0. Нераспознанные инструкции помечаются `valid:false`.
- Успех: JSON в stdout и код 0. Ошибка: JSON в stderr и ненулевой код.
- Предельный размер входа: 64 МиБ для анализа и 64 КиБ для дизассемблирования. Имена, количество записей и диапазоны таблиц тоже ограничены. Повреждённые или неподдерживаемые структуры могут быть отклонены; это инспектор, а не проверка пригодности файла к загрузке Windows.

Поддерживаются только документированные форматы. В статическом анализаторе не реализованы PE32, другие архитектуры, BigObj, расширенные счётчики релокаций COFF, delay-load imports, графика и специфичные форматы Xbox. Обычные таблицы PE должны помещаться в поддерживаемых файловых диапазонах; анализатор не реконструирует память процесса.

## Fuzz smoke на Linux

```sh
rustup toolchain install nightly --profile minimal
cargo +stable install cargo-fuzz --locked --version 0.13.1
python3 tests/fixtures.py build/fuzz-seeds
(cd rust && cargo +nightly fuzz run --fuzz-dir ../fuzz pe_coff ../build/fuzz-seeds -- -runs=10000 -max_len=16384)
```

Источники: [Microsoft PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [iced-x86](https://github.com/icedland/iced) (MIT), [serde_json](https://github.com/serde-rs/json) (MIT OR Apache-2.0). Зависимости не скопированы в проект. Что фактически проверено, перечислено в [STATUS.md](STATUS.md).

## Phase 1

```sh
./build/linux/ProjectVI cfg build/examples/code.bin 0x140001000
./build/linux/ProjectVI preflight build/examples/sample.exe
./build/linux/ProjectVI shader path/to/own-shader.dxil
```

- **CFG:** входные данные — сырые x86-64 байты; первый байт считается входом. Результат включает достижимые блоки, прямые вызовы и переходы, эвристические границы функций с оценкой уверенности и неизвестные цели косвенных переходов. Для C, C++, Rust и Assembly тест собирает функции, извлекает машинный код и анализирует его без запуска.
- **PE preflight:** статическая проверка конфликтов W+X по 4 КиБ страницам и узкого списка импортов для тестовых файлов. Это не допуск к исполнению и не проверка фактических прав страниц.
- **Исполнение тестов:** CTest сравнивает обычный и контролируемый запуск фиксированной ABI-фикстуры, собранной из этого репозитория. Оба режима используют загрузчик ОС; при таймауте завершается прямой дочерний процесс. Это не песочница и не загрузчик произвольных PE. Импорты и релокации при обычном запуске обрабатывает ОС.
- **Runtime:** C++23-примитивы для страниц данных RW, событий, ограниченных семафоров, потоков с кооперативной остановкой и монотонных таймаутов. Страницы кода не выделяются.
- **Шейдеры:** анализ заголовков и частей стандартных DXBC/DXIL; известные стадии и модели, без выполнения или трансляции. Если `dxc` (или `fxc` на Windows) виден в PATH при конфигурации, CTest компилирует собственные HLSL-фикстуры. Наличие метаданных не доказывает, что шейдер валиден для GPU.

Справка: [Microsoft x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention), [DirectX Shader Compiler](https://github.com/microsoft/DirectXShaderCompiler).
