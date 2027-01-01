'use strict';
/*
 * silence-hook: prologue-free API interposition for Kestrel (Windows, x86/x64).
 *
 * Why: Kestrel's Interceptor.attach() rewrites the first bytes of the target
 * function (inline detour). Anti-tamper code that compares an export's prologue
 * against the on-disk image sees that immediately. This module never touches
 * code bytes: it redirects the *pointers* that lead to the function.
 *
 *   - IAT redirection (default): every loaded module's import address table
 *     entries that point at the target export are rewritten to point at a
 *     NativeCallback thunk. The function's own code stays byte-identical.
 *   - EAT redirection (opt-in, eat: true): the target module's export address
 *     table slot is rewritten too, so GetProcAddress() callers also land on the
 *     thunk. Use only when no integrity check locates the function through
 *     GetProcAddress (such a check would hash the thunk instead of the image).
 *
 * Usage:
 *   const hooks = [];
 *   hooks.push(PtrHook.attach('winhttp.dll', 'WinHttpOpen', {
 *     ret: 'pointer',
 *     args: ['pointer', 'uint32', 'pointer', 'pointer', 'uint32'],
 *     onEnter(args) { ...; return args; },          // optional
 *     onLeave(retval) { ...; return retval; }       // optional
 *   }));
 *   // after new modules load: PtrHook.rescan();
 *
 * Hook object: hook.detach() restores every slot/product it changed.
 */

var PtrHook = (function () {
  var hooks = [];

  function ptrSize() {
    return Process.pointerSize;
  }

  function readU16(p) { return Memory.readU16(p); }
  function readU32(p) { return Memory.readU32(p); }
  function readPtr(p) { return Memory.readPointer(p); }

  function parseHeaders(mod) {
    var base = mod.base;
    var e_lfanew = readU32(base.add(0x3c));
    var nt = base.add(e_lfanew);
    if (readU32(nt) !== 0x00004550) // 'PE\0\0'
      return null;
    var fileHeader = nt.add(4);
    var machine = readU16(fileHeader);
    var sizeOfOptional = readU16(fileHeader.add(0x10));
    var opt = nt.add(0x18);
    var magic = readU16(opt);
    var is64 = magic === 0x20b;
    var dataDirRel = is64 ? 0x70 : 0x60;
    var numDirs = readU32(opt.add(is64 ? 0x6c : 0x5c));
    var dirs = opt.add(dataDirRel);
    function dir(i) {
      if (i >= numDirs)
        return { rva: 0, size: 0 };
      return { rva: readU32(dirs.add(i * 8)), size: readU32(dirs.add(i * 8 + 4)) };
    }
    return {
      base: base,
      is64: is64,
      machine: machine,
      exportDir: dir(0),
      importDir: dir(1)
    };
  }

  // Returns { module, slot (NativePointer to EAT entry), address (NativePointer) }
  // after chasing forwarders. Returns null when the export is not found.
  function resolveExport(mod, exportName) {
    var h = parseHeaders(mod);
    if (!h || h.exportDir.rva === 0)
      return null;
    var exp = h.base.add(h.exportDir.rva);
    var numberOfNames = readU32(exp.add(0x18));
    var addressOfFunctions = h.base.add(readU32(exp.add(0x1c)));
    var addressOfNames = h.base.add(readU32(exp.add(0x20)));
    var addressOfOrdinals = h.base.add(readU32(exp.add(0x24)));

    var lo = 0, hi = numberOfNames - 1;
    var index = -1;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      var namePtr = h.base.add(readU32(addressOfNames.add(mid * 4)));
      var s = Memory.readCString(namePtr);
      if (s === exportName) { index = mid; break; }
      if (s < exportName) lo = mid + 1; else hi = mid - 1;
    }
    if (index === -1)
      return null;

    var ordinalIndex = readU16(addressOfOrdinals.add(index * 2));
    var slot = addressOfFunctions.add(ordinalIndex * 4);
    var funcRva = readU32(slot);
    if (funcRva === 0)
      return null;

    // Forwarded export: RVA inside the export directory -> "DLL.Func" string.
    if (funcRva >= h.exportDir.rva && funcRva < h.exportDir.rva + h.exportDir.size) {
      var forwarder = Memory.readCString(h.base.add(funcRva));
      var dot = forwarder.lastIndexOf('.');
      if (dot === -1)
        return null;
      var dll = forwarder.substring(0, dot);
      var func = forwarder.substring(dot + 1);
      var target = findModuleByShortName(dll);
      if (target === null)
        return null;
      return resolveExport(target, func);
    }

    return { module: mod, slot: slot, address: h.base.add(funcRva) };
  }

  function findModuleByShortName(shortName) {
    var want = shortName.toLowerCase();
    if (!want.endsWith('.dll'))
      want += '.dll';
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
      if (mods[i].name.toLowerCase() === want)
        return mods[i];
    }
    return null;
  }

  // All IAT slots (in every loaded module) whose current value equals `address`.
  function findImportSlots(address) {
    var ps = ptrSize();
    var out = [];
    var mods = Process.enumerateModules();
    for (var m = 0; m < mods.length; m++) {
      var mod = mods[m];
      var h;
      try { h = parseHeaders(mod); } catch (e) { continue; }
      if (!h || h.importDir.rva === 0)
        continue;
      var desc = h.base.add(h.importDir.rva);
      for (var d = 0; d < 4096; d++) {
        var cur = desc.add(d * 20);
        var oftRva = readU32(cur);
        var ftRva = readU32(cur.add(16));
        if (oftRva === 0 && ftRva === 0)
          break;
        if (ftRva === 0)
          continue;
        var iat = h.base.add(ftRva);
        for (var i = 0; i < 65536; i++) {
          var slot = iat.add(i * ps);
          var val = readPtr(slot);
          if (val.isNull())
            break;
          if (val.equals(address))
            out.push({ module: mod, slot: slot });
        }
      }
    }
    return out;
  }

  function patchPointer(slot, value) {
    var pageSize = Process.pageSize;
    var page = slot.and(ptr('~' + (pageSize - 1)));
    var oldProt = Memory.protect(page, pageSize, 'rw-');
    slot.writePointer(value);
    if (oldProt !== false)
      Memory.protect(page, pageSize, 'r--');
  }

  function attach(moduleName, exportName, options) {
    var mod = Process.findModuleByName(moduleName);
    if (mod === null)
      throw new Error('PtrHook: module not loaded: ' + moduleName);
    var resolved = resolveExport(mod, exportName);
    if (resolved === null)
      throw new Error('PtrHook: export not found: ' + moduleName + '!' + exportName);

    var retType = options.ret;
    var argTypes = options.args;
    var abi = options.abi;
    var orig = abi !== undefined
        ? new NativeFunction(resolved.address, retType, argTypes, abi)
        : new NativeFunction(resolved.address, retType, argTypes);

    var impl = function () {
      var args = Array.prototype.slice.call(arguments);
      var ctx = {};
      var callArgs = args;
      var retval;
      try {
        if (options.onEnter !== undefined) {
          var res = options.onEnter.call(ctx, args);
          if (Array.isArray(res))
            callArgs = res;
        }
      } catch (e) {
        // never let a hook bug break the target
      }
      try {
        retval = orig.apply(null, callArgs);
      } catch (e) {
        retval = undefined;
      }
      try {
        if (options.onLeave !== undefined)
          retval = options.onLeave.call(ctx, retval);
      } catch (e) {
      }
      return retval;
    };
    var callback = abi !== undefined
        ? new NativeCallback(impl, retType, argTypes, abi)
        : new NativeCallback(impl, retType, argTypes);

    var hook = {
      moduleName: moduleName,
      exportName: exportName,
      address: resolved.address,
      thunk: callback,
      slots: [],
      detach: function () {
        for (var i = 0; i < hook.slots.length; i++) {
          try { patchPointer(hook.slots[i].slot, resolved.address); } catch (e) {}
        }
        hook.slots = [];
        var idx = hooks.indexOf(hook);
        if (idx !== -1)
          hooks.splice(idx, 1);
      }
    };

    hooks.push(hook);
    rescan();

    if (options.eat === true) {
      // EAT slot is a 32-bit RVA, not a pointer: point it at our thunk only if
      // the thunk lives within the module's 32-bit RVA reach; otherwise skip.
      try {
        var h = parseHeaders(resolved.module);
        var thunkRva = callback.sub(h.base).toUInt32();
        if (thunkRva < 0x80000000) {
          var oldRva = readU32(resolved.slot);
          patchU32(resolved.slot, thunkRva);
          hook.eatSlot = { slot: resolved.slot, oldRva: oldRva };
        }
      } catch (e) {
      }
    }

    return hook;
  }

  function patchU32(slot, value) {
    var pageSize = Process.pageSize;
    var page = slot.and(ptr('~' + (pageSize - 1)));
    var oldProt = Memory.protect(page, pageSize, 'rw-');
    slot.writeU32(value);
    if (oldProt !== false)
      Memory.protect(page, pageSize, 'r--');
  }

  // Re-scan IATs (call after loading modules / delay-loaded imports).
  function rescan() {
    for (var i = 0; i < hooks.length; i++) {
      var hook = hooks[i];
      var slots;
      try { slots = findImportSlots(hook.address); } catch (e) { continue; }
      for (var j = 0; j < slots.length; j++) {
        var s = slots[j];
        var already = false;
        for (var k = 0; k < hook.slots.length; k++) {
          if (hook.slots[k].slot.equals(s.slot)) { already = true; break; }
        }
        if (already)
          continue;
        try {
          patchPointer(s.slot, hook.thunk);
          hook.slots.push(s);
        } catch (e) {
        }
      }
    }
  }

  return {
    attach: attach,
    rescan: rescan,
    hooks: hooks
  };
})();
