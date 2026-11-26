// Sentinel fixed export script (Ghidra headless post-script). Read-only: it never patches, saves or runs anything.
// Writes one JSON object per line to the output file named by the first script argument:
//   {"type":"header",...} {"type":"function",...}* {"type":"pseudocode",...}* {"type":"end",...}
// A missing "end" line tells Sentinel the export was cut short (timeout, cancellation, crash).
// Arguments: <output file> <max functions> <max pseudocode functions> <max pseudocode chars> <decompile timeout s>
//@category Sentinel
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Reference;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class SentinelExport extends GhidraScript {
    private static final int MAX_EDGES = 2000;
    private static final int MAX_IMPORTS = 500;
    private static final int MAX_STRINGS = 32;
    private static final int MAX_STRING_CHARS = 256;
    private static final int MAX_INSTRUCTIONS = 50000;

    private Writer out;
    private int lines;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5) {
            printerr("SentinelExport: expected 5 arguments");
            return;
        }
        int maxFunctions = Integer.parseInt(args[1]);
        int maxPseudo = Integer.parseInt(args[2]);
        int maxChars = Integer.parseInt(args[3]);
        int decompTimeout = Integer.parseInt(args[4]);
        out = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(new File(args[0])), StandardCharsets.UTF_8));
        try {
            export(maxFunctions, maxPseudo, maxChars, decompTimeout);
        } finally {
            out.close();
        }
    }

    private void export(int maxFunctions, int maxPseudo, int maxChars, int decompTimeout) throws Exception {
        StringBuilder h = new StringBuilder("{\"type\":\"header\",\"format\":\"sentinel-ghidra-export\",\"version\":1");
        h.append(",\"ghidra_version\":").append(q(getGhidraVersion()));
        h.append(",\"program\":{\"name\":").append(q(currentProgram.getName()));
        h.append(",\"language\":").append(q(String.valueOf(currentProgram.getLanguageID())));
        h.append(",\"compiler\":").append(q(String.valueOf(currentProgram.getCompilerSpec().getCompilerSpecID())));
        h.append(",\"executable_format\":").append(q(currentProgram.getExecutableFormat()));
        h.append(",\"image_base\":").append(q(Long.toHexString(currentProgram.getImageBase().getOffset())));
        h.append("}}");
        line(h.toString());

        List<Function> candidates = new ArrayList<>();
        List<Integer> importCounts = new ArrayList<>();
        int count = 0;
        boolean truncated = false;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) {
                return; // no end line: Sentinel reports the export as partial
            }
            Function f = it.next();
            if (count >= maxFunctions) {
                truncated = true;
                break;
            }
            count++;
            int imports = function(f);
            if (!f.isThunk()) {
                candidates.add(f);
                importCounts.add(imports);
            }
        }

        // Pseudocode for a bounded selection: functions calling the most imported APIs first.
        Integer[] order = new Integer[candidates.size()];
        for (int i = 0; i < order.length; i++) {
            order[i] = i;
        }
        java.util.Arrays.sort(order, (a, b) -> importCounts.get(b) - importCounts.get(a));
        int done = 0;
        if (maxPseudo > 0 && order.length > 0) {
            DecompInterface ifc = new DecompInterface();
            try {
                ifc.setOptions(new DecompileOptions());
                ifc.openProgram(currentProgram);
                for (Integer idx : order) {
                    if (done >= maxPseudo || monitor.isCancelled()) {
                        break;
                    }
                    Function f = candidates.get(idx);
                    String addr = hex(f.getEntryPoint());
                    DecompileResults res = ifc.decompileFunction(f, decompTimeout, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        String text = res.getDecompiledFunction().getC();
                        boolean cut = text.length() > maxChars;
                        if (cut) {
                            text = text.substring(0, maxChars);
                        }
                        line("{\"type\":\"pseudocode\",\"address\":" + q(addr) + ",\"text\":" + q(text)
                                + ",\"truncated\":" + cut + "}");
                    } else {
                        line("{\"type\":\"pseudocode\",\"address\":" + q(addr) + ",\"error\":\"decompile_failed\"}");
                    }
                    done++;
                }
            } finally {
                ifc.dispose();
            }
        }
        if (monitor.isCancelled()) {
            return;
        }
        line("{\"type\":\"end\",\"functions\":" + count + ",\"pseudocode\":" + done + ",\"truncated\":" + truncated + "}");
    }

    private int function(Function f) throws Exception {
        Set<String> calls = new LinkedHashSet<>();
        List<String> imports = new ArrayList<>();
        for (Function c : f.getCalledFunctions(monitor)) {
            Function target = c.isThunk() ? c.getThunkedFunction(true) : c;
            if (target != null && target.isExternal()) {
                ExternalLocation loc = target.getExternalLocation();
                if (loc != null && imports.size() < MAX_IMPORTS) {
                    imports.add("{\"dll\":" + q(loc.getLibraryName()) + ",\"name\":" + q(loc.getLabel()) + "}");
                }
            } else if (calls.size() < MAX_EDGES) {
                calls.add(q(hex(c.getEntryPoint())));
            }
        }
        Set<String> callers = new LinkedHashSet<>();
        for (Function c : f.getCallingFunctions(monitor)) {
            if (callers.size() >= MAX_EDGES) {
                break;
            }
            callers.add(q(hex(c.getEntryPoint())));
        }
        Set<String> strings = new LinkedHashSet<>();
        InstructionIterator ins = currentProgram.getListing().getInstructions(f.getBody(), true);
        int seen = 0;
        while (ins.hasNext() && strings.size() < MAX_STRINGS && seen++ < MAX_INSTRUCTIONS) {
            Instruction i = ins.next();
            for (Reference r : i.getReferencesFrom()) {
                Data d = getDataAt(r.getToAddress());
                if (d != null && d.hasStringValue() && strings.size() < MAX_STRINGS) {
                    String s = String.valueOf(d.getValue());
                    strings.add(q(s.length() > MAX_STRING_CHARS ? s.substring(0, MAX_STRING_CHARS) : s));
                }
            }
        }
        int xrefsIn = currentProgram.getReferenceManager().getReferenceCountTo(f.getEntryPoint());
        StringBuilder b = new StringBuilder("{\"type\":\"function\"");
        b.append(",\"address\":").append(q(hex(f.getEntryPoint())));
        b.append(",\"name\":").append(q(f.getName()));
        b.append(",\"size\":").append(f.getBody().getNumAddresses());
        b.append(",\"is_thunk\":").append(f.isThunk());
        b.append(",\"signature\":").append(q(f.getSignature().getPrototypeString()));
        b.append(",\"xrefs_in\":").append(xrefsIn);
        b.append(",\"calls\":[").append(String.join(",", calls)).append("]");
        b.append(",\"called_by\":[").append(String.join(",", callers)).append("]");
        b.append(",\"imports\":[").append(String.join(",", imports)).append("]");
        b.append(",\"strings\":[").append(String.join(",", strings)).append("]}");
        line(b.toString());
        return imports.size();
    }

    private void line(String s) throws Exception {
        out.write(s);
        out.write("\n");
        if (++lines % 50 == 0) {
            out.flush();
        }
    }

    private static String hex(Address a) {
        return Long.toHexString(a.getOffset());
    }

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c == '\u2028' || c == '\u2029') {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.append('"').toString();
    }
}
