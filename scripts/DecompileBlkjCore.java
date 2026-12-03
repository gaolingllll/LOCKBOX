// Decompile all x<10hex> exports, LockBox string xref functions, and their internal callees in libblkj_core.so.
// @category Analysis

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.regex.Pattern;

public class DecompileBlkjCore extends GhidraScript {

    private static final Pattern OBF_EXPORT = Pattern.compile("^x[0-9a-f]{10}$");

    private boolean isSkippedHelper(Function fn) {
        if (fn == null || fn.isExternal() || fn.isThunk()) {
            return true;
        }
        String name = fn.getName();
        if (name.startsWith("_ZNSt") || name.startsWith("_ZNKSt") ||
            name.startsWith("_Unwind") || name.startsWith("__cxa") ||
            name.startsWith("__gxx") || name.startsWith("std::") ||
            name.startsWith("operator") || name.startsWith("__emutls")) {
            return true;
        }
        return false;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String outCPath = args.length > 0 ? args[0] : "D:\\Work\\SandBox2\\分析\\40_中间产物\\libblkj_core_decompiled.c";
        String outIdxPath = args.length > 1 ? args[1] : "D:\\Work\\SandBox2\\分析\\60_日志\\05_blkj_core_index.txt";

        long imageBase = currentProgram.getImageBase().getOffset();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();

        Map<Address, Function> seeds = new LinkedHashMap<>();
        List<String> stringXrefLines = new ArrayList<>();

        // 1. Collect all x<10hex> exports
        FunctionIterator fit = fm.getFunctions(true);
        while (fit.hasNext()) {
            Function fn = fit.next();
            if (OBF_EXPORT.matcher(fn.getName()).matches()) {
                seeds.put(fn.getEntryPoint(), fn);
            }
        }

        // 2. Collect functions referencing LockBox/ or SigEd25519 or segmented strings
        DataIterator dit = currentProgram.getListing().getDefinedData(true);
        while (dit.hasNext()) {
            Data d = dit.next();
            if (d.hasStringValue()) {
                Object val = d.getValue();
                if (val instanceof String) {
                    String s = (String) val;
                    if (s.contains("LockBox/") || s.contains("SigEd25519") ||
                        s.contains("segmented") || s.contains("box_license") ||
                        s.contains("manifest") || s.contains("fixed-block")) {
                        long rel = d.getAddress().getOffset() - imageBase;
                        StringBuilder sb = new StringBuilder();
                        sb.append(String.format("STRING @rel=0x%x: %s -> xrefs:", rel, s));
                        ReferenceIterator rit = rm.getReferencesTo(d.getAddress());
                        while (rit.hasNext()) {
                            Reference ref = rit.next();
                            Function fn = fm.getFunctionContaining(ref.getFromAddress());
                            if (fn != null) {
                                long frel = fn.getEntryPoint().getOffset() - imageBase;
                                sb.append(String.format(" %s(0x%x)", fn.getName(), frel));
                                if (!isSkippedHelper(fn)) {
                                    seeds.putIfAbsent(fn.getEntryPoint(), fn);
                                }
                            } else {
                                sb.append(String.format(" @0x%x", ref.getFromAddress().getOffset() - imageBase));
                            }
                        }
                        stringXrefLines.add(sb.toString());
                    }
                }
            }
        }

        // 3. BFS from seeds up to depth 4, capping at 160 functions
        Map<Address, Integer> depthMap = new LinkedHashMap<>();
        Queue<Function> queue = new ArrayDeque<>();
        for (Function fn : seeds.values()) {
            depthMap.put(fn.getEntryPoint(), 0);
            queue.add(fn);
        }

        while (!queue.isEmpty() && depthMap.size() < 160) {
            Function cur = queue.poll();
            int depth = depthMap.get(cur.getEntryPoint());
            if (depth >= 4) {
                continue;
            }
            Set<Function> callees = cur.getCalledFunctions(monitor);
            for (Function callee : callees) {
                if (isSkippedHelper(callee)) {
                    continue;
                }
                long rel = callee.getEntryPoint().getOffset() - imageBase;
                // Skip very high libc++/unwind region if above 0x95000
                if (rel >= 0x95000L) {
                    continue;
                }
                if (!depthMap.containsKey(callee.getEntryPoint())) {
                    depthMap.put(callee.getEntryPoint(), depth + 1);
                    queue.add(callee);
                    if (depthMap.size() >= 160) {
                        break;
                    }
                }
            }
        }

        List<Function> ordered = new ArrayList<>();
        for (Address addr : depthMap.keySet()) {
            ordered.add(fm.getFunctionAt(addr));
        }
        ordered.sort(Comparator.comparingInt((Function f) -> depthMap.get(f.getEntryPoint()))
                .thenComparingLong(f -> f.getEntryPoint().getOffset()));

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);

        File outC = new File(outCPath);
        outC.getParentFile().mkdirs();
        File outIdx = new File(outIdxPath);
        outIdx.getParentFile().mkdirs();

        try (BufferedWriter cw = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(outC), StandardCharsets.UTF_8));
             BufferedWriter iw = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(outIdx), StandardCharsets.UTF_8))) {

            iw.write("=== STRING XREFS ===\n");
            for (String line : stringXrefLines) {
                iw.write(line + "\n");
            }
            iw.write("\n=== DECOMPILED FUNCTIONS (" + ordered.size() + ") ===\n");

            cw.write("/* Decompiled libblkj_core.so - imageBase=0x" + Long.toHexString(imageBase) + " */\n\n");

            for (Function fn : ordered) {
                long rel = fn.getEntryPoint().getOffset() - imageBase;
                long bodySize = fn.getBody().getNumAddresses();
                int depth = depthMap.get(fn.getEntryPoint());

                List<String> calleeNames = new ArrayList<>();
                for (Function c : fn.getCalledFunctions(monitor)) {
                    long crel = c.isExternal() ? -1L : (c.getEntryPoint().getOffset() - imageBase);
                    calleeNames.add(crel >= 0 ? String.format("%s@0x%x", c.getName(), crel) : c.getName());
                }
                calleeNames.sort(String::compareTo);

                String header = String.format(
                    "[d=%d] rel=0x%06x size=%5d %s  calls=%s",
                    depth, rel, bodySize, fn.getName(), calleeNames.toString()
                );
                iw.write(header + "\n");

                cw.write("/* =====================================================================\n");
                cw.write(" * " + header + "\n");
                cw.write(" * Signature: " + fn.getSignature(true).getPrototypeString() + "\n");
                cw.write(" * ===================================================================== */\n");

                DecompileResults res = ifc.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    cw.write(res.getDecompiledFunction().getC());
                    cw.write("\n\n");
                } else {
                    String err = (res != null) ? res.getErrorMessage() : "null result";
                    cw.write("/* DECOMPILE FAILED: " + err + " */\n\n");
                }
            }
        } finally {
            ifc.dispose();
        }

        println("Decompiled " + ordered.size() + " functions to " + outCPath);
    }
}
