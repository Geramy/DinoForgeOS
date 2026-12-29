use alloc::string::String;

use crate::bloom::{GnuHashLookup, gnu_hash};
use crate::elf64::{ELF64_SYM_SIZE, Elf64Error, Elf64Sym, SHN_UNDEF};
use crate::loader::DsoHandle;
use crate::reloc::{RelocError, TlsRelocBinding};

use super::backend::LiveBackend;
use super::linker::LiveLinker;
use super::types::LiveLoadError;

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn read_sym_name(
        &self,
        symtab_va: Option<u64>,
        syment: u64,
        strtab_va: Option<u64>,
        sym_idx: u32,
    ) -> Result<(Elf64Sym, String), LiveLoadError> {
        let sym_base = symtab_va.ok_or(Elf64Error::InvalidSymbolTable)?;
        let str_base = strtab_va.ok_or(Elf64Error::InvalidStringTable)?;
        let bytes = self
            .backend
            .read_mem_bytes(sym_base + (sym_idx as u64) * syment, ELF64_SYM_SIZE)
            .ok_or(Elf64Error::InvalidSymbolTable)?;
        let sym = Elf64Sym::parse(&bytes).ok_or(Elf64Error::InvalidSymbolTable)?;
        let name = self
            .backend
            .read_mem_cstr(str_base + sym.st_name as u64, 512)
            .ok_or(Elf64Error::InvalidStringTable)?;
        Ok((sym, name))
    }

    pub(crate) fn resolve_rela_sym_addr(
        &mut self,
        symtab_va: Option<u64>,
        syment: u64,
        strtab_va: Option<u64>,
        sym_idx: u32,
        search_order: &[DsoHandle],
    ) -> Result<u64, LiveLoadError> {
        let (sym, name) = self.read_sym_name(symtab_va, syment, strtab_va, sym_idx)?;
        if let Some(addr) = self.lookup_symbol_in_scope(&name, search_order) {
            return Ok(addr);
        }
        if let Some(addr) = Self::lookup_rtld_builtin(&name) {
            return Ok(addr);
        }
        if sym.is_weak() {
            return Ok(0);
        }
        Err(RelocError::UnresolvedSymbol(name).into())
    }

    pub(crate) fn resolve_rela_tls_binding(
        &mut self,
        self_handle: DsoHandle,
        symtab_va: Option<u64>,
        syment: u64,
        strtab_va: Option<u64>,
        sym_idx: u32,
        search_order: &[DsoHandle],
    ) -> Result<TlsRelocBinding, LiveLoadError> {
        if sym_idx == 0 {
            let tls = self
                .dsos
                .get(&self_handle)
                .and_then(|d| d.tls_module)
                .ok_or_else(|| RelocError::UnresolvedSymbol(String::from("<local-tls>")))?;
            return Ok(TlsRelocBinding {
                mod_id: tls.mod_id,
                sym_offset: 0,
                static_tp_offset: tls.static_tp_offset,
            });
        }
        let (sym, name) = self.read_sym_name(symtab_va, syment, strtab_va, sym_idx)?;
        if (sym.st_info >> 4) == 0 && sym.st_shndx != SHN_UNDEF {
            let tls = self
                .dsos
                .get(&self_handle)
                .and_then(|d| d.tls_module)
                .ok_or_else(|| RelocError::UnresolvedSymbol(name.clone()))?;
            return Ok(TlsRelocBinding {
                mod_id: tls.mod_id,
                sym_offset: sym.st_value,
                static_tp_offset: tls.static_tp_offset,
            });
        }
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(name.as_bytes());
        for &h in search_order {
            if let Some(dso) = self.dsos.get(&h)
                && let Some(ref gh) = dso.gnu_hash
            {
                self.metrics.bloom_checks += 1;
                match gh.lookup_with_hash(&name, hash) {
                    GnuHashLookup::Found(m) => {
                        if let Some(tls) = dso.tls_module {
                            return Ok(TlsRelocBinding {
                                mod_id: tls.mod_id,
                                sym_offset: m.sym.st_value,
                                static_tp_offset: tls.static_tp_offset,
                            });
                        }
                    }
                    GnuHashLookup::BloomRejected => {
                        self.metrics.bloom_rejections += 1;
                    }
                    GnuHashLookup::ChainMiss => {}
                }
            }
        }
        if sym.st_shndx != SHN_UNDEF
            && let Some(tls) = self.dsos.get(&self_handle).and_then(|d| d.tls_module)
        {
            return Ok(TlsRelocBinding {
                mod_id: tls.mod_id,
                sym_offset: sym.st_value,
                static_tp_offset: tls.static_tp_offset,
            });
        }
        if sym.is_weak() {
            return Ok(TlsRelocBinding {
                mod_id: 0,
                sym_offset: 0,
                static_tp_offset: 0,
            });
        }
        Err(RelocError::UnresolvedSymbol(name).into())
    }

    pub(crate) fn lookup_symbol_in_scope(&mut self, name: &str, scope: &[DsoHandle]) -> Option<u64> {
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(name.as_bytes());
        for &h in scope {
            if let Some(dso) = self.dsos.get(&h)
                && let Some(ref gh) = dso.gnu_hash
            {
                self.metrics.bloom_checks += 1;
                match gh.lookup_with_hash(name, hash) {
                    GnuHashLookup::Found(m) => {
                        return Some(dso.load_bias.wrapping_add(m.sym.st_value));
                    }
                    GnuHashLookup::BloomRejected => {
                        self.metrics.bloom_rejections += 1;
                    }
                    GnuHashLookup::ChainMiss => {}
                }
            }
        }
        None
    }
}
