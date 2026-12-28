"""Add progress to the staged copy of the SHA-256 pinned vmlinux-to-elf 1.0."""


def _instrument(path, edits):
    # Keep the shebang, encoding and upstream algorithm. Catch a changed wheel
    # when packaging on the host, not halfway through a build on the phone.
    source = path.read_text(encoding="utf-8")
    for old, new, expected in edits:
        if source.count(old) != expected:
            raise ValueError(f"unexpected vmlinux-to-elf source in {path.name}: {old!r}")
        source = source.replace(old, new)
    lines = source.splitlines(keepends=True)
    lines.insert(2, "# MadeInHeaven, 2026-12-27: report completed build work.\n"
                    "import build_progress as _mih\n")
    source = "".join(lines)
    compile(source, str(path), "exec")
    path.write_text(source, encoding="utf-8", newline="\n")


def instrument_elf(vendor):
    package = vendor / "vmlinux_to_elf"
    _instrument(package / "core/architecture_detecter.py", [
        ("for architecture, prologue in architecture_to_prologue_regex.items():",
         'for architecture, prologue in _mih.counted("ELF 核对架构特征", architecture_to_prologue_regex.items()):', 1),
    ])
    _instrument(package / "core/kallsyms.py", [
        # The reverse search can skip ranges and end anywhere. Report distance
        # from the end of the image, never infer a percentage of search work.
        ("        while self.elf64_rela_start >= rela64_size:",
         '        scan = _mih.Counter("ELF 从镜像末尾向前搜索重定位表", unit="B")\n'
         '        checkpoint = len(self.kernel_img) - 262144\n'
         '        while self.elf64_rela_start >= rela64_size:\n'
         '            if self.elf64_rela_start <= checkpoint:\n'
         '                scan.update(len(self.kernel_img) - self.elf64_rela_start)\n'
         '                checkpoint = self.elf64_rela_start - 262144', 1),
        ("        count = len(elf64_rela)",
         '        scan.update(len(self.kernel_img) - self.elf64_rela_start, final=True)\n'
         '        count = len(elf64_rela)', 1),
        ("for rela in self.elf64_rela:",
         'for rela in _mih.counted("ELF 检查并应用重定位", self.elf64_rela):', 1),
        # Candidate boundaries can move backwards. The DP table grows across
        # attempts, so report its cumulative size rather than restarting at 0.
        ("        dp = []",
         '        boundaries = _mih.Counter("ELF 校验符号名称表边界", unit="B")\n'
         '        dp = []', 1),
        ("                curr = self.kernel_img[self.kallsyms_markers__offset - i]",
         '                if i % 65536 == 0:\n'
         '                    boundaries.update(i)\n'
         '                curr = self.kernel_img[self.kallsyms_markers__offset - i]', 1),
        ("        position = needle\n",
         '        boundaries.update(len(dp), final=True)\n'
         '        position = needle\n', 1),
        ("for num_symbol in range(self.num_symbols):",
         'for num_symbol in _mih.counted("ELF 解码符号名称", range(self.num_symbols)):', 1),
        ("for symbol_address, symbol_name in zip(\n            self.kernel_addresses, self.symbol_names\n"
         "        ):\n            symbol = KallsymsSymbol()",
         'for symbol_address, symbol_name in _mih.counted(\n'
         '            "ELF 关联名称和地址", zip(self.kernel_addresses, self.symbol_names),\n'
         '            min(len(self.kernel_addresses), len(self.symbol_names))\n'
         '        ):\n            symbol = KallsymsSymbol()', 1),
    ])
    _instrument(package / "core/elf_symbolizer.py", [
        ("for symbol in kallsyms_finder.symbols:",
         'for symbol in _mih.counted("ELF 构建 .symtab", kallsyms_finder.symbols):', 1),
        ("for rela in kallsyms_finder.elf64_rela:",
         'for rela in _mih.counted("ELF 构建 .rela.dyn", kallsyms_finder.elf64_rela):', 1),
    ])
    _instrument(package / "utils/elf.py", [
        ("for symbol in self.symbol_table:\n            symbol.st_name =",
         'for symbol in _mih.counted("ELF 构建 .strtab 名称索引", self.symbol_table):\n'
         '            symbol.st_name =', 1),
        ("sorted(self.symbol_table, key=local_symbols_first)",
         '_mih.counted("ELF 写入 .symtab", sorted(self.symbol_table, key=local_symbols_first))', 1),
        ("for relocation in self.relocation_table:\n            relocation.serialize(data)",
         'for relocation in _mih.counted(f"ELF 写入 {self.section_name}", self.relocation_table):\n'
         '            relocation.serialize(data)', 2),
        ("        end_of_contents = data.tell()",
         '        end_of_contents = data.tell()\n'
         '        if end_of_contents > start_of_contents:\n'
         '            _mih.note(f"ELF 节 {self.section_name} 已写入 {end_of_contents - start_of_contents} B")', 1),
    ])
