package com.witnyx.cloud.dossier;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * A text-only PDF 1.7, written by hand (ruling 12): A4 pages of 9-point Courier on a leading of 11 points, inside
 * margins of 50 points, 90 characters to a line and as many lines to a page as fit, a heading in Courier-Bold, and
 * "page N of M" at the foot of each page. A longer {@link #line} (or heading) continues on lines marked "| "
 * ({@link #wrap}); a {@link #fixedLine}, for the service's own fixed text only, wraps without the mark
 * ({@link #wrapFixed}).
 *
 * <p>The file has a catalog, a page tree, one page and one uncompressed content stream per page, the two fonts
 * (standard Type 1 fonts with {@code WinAnsiEncoding}, not embedded) and an {@code /Info} dictionary with
 * {@code /Producer} and {@code /CreationDate}; then a cross-reference table and a trailer without {@code /ID}. Nothing
 * in it depends on anything but the lines and the given time, so the same lines always give the same bytes.
 *
 * <p>The text must already be safe: every character printable ASCII ({@code 0x20} to {@code 0x7E}). {@link DossierPdf}
 * makes it so; this class refuses anything else rather than guess.
 */
final class PdfWriter {

    /** Characters to a line. A longer line wraps at a space; a word longer than a line is cut. */
    static final int WIDTH = 90;
    static final int PAGE_WIDTH = 595;
    static final int PAGE_HEIGHT = 842;
    static final int MARGIN = 50;
    static final int FONT_SIZE = 9;
    static final int LEADING = 11;
    /** The first line's baseline: one font size below the top margin. */
    private static final int TOP = PAGE_HEIGHT - MARGIN - FONT_SIZE;
    /** Every baseline from {@link #TOP} down to the bottom margin: 67. */
    static final int LINES_PER_PAGE = (TOP - MARGIN) / LEADING + 1;
    /** The page number's baseline, inside the bottom margin. */
    private static final int FOOTER = MARGIN - 2 * LEADING;
    /** A continuation line hangs this much deeper than the line it continues. */
    private static final int HANG = 2;
    /** The mark at the start of every continuation line, after its indentation; no line of a dossier starts so. */
    private static final String CONTINUED = "| ";

    private static final String REFUSED = "text must be printable ASCII";
    private static final DateTimeFormatter PDF_DATE =
            DateTimeFormatter.ofPattern("'D:'uuuuMMddHHmmss'Z'", Locale.ROOT).withZone(ZoneOffset.UTC);
    /** The header, then a comment of four bytes above 127, which marks the file as binary for transfer tools. */
    private static final byte[] HEADER = {'%', 'P', 'D', 'F', '-', '1', '.', '7', '\n',
            '%', (byte) 0xE2, (byte) 0xE3, (byte) 0xCF, (byte) 0xD3, '\n'};

    private static final int CATALOG = 1;
    private static final int PAGES = 2;
    private static final int REGULAR = 3;
    private static final int BOLD = 4;
    private static final int INFO = 5;
    /** Page {@code k} (from 0) is object {@code FIRST_PAGE + 2k}, and its content stream the next object. */
    private static final int FIRST_PAGE = 6;

    private record Line(boolean bold, String text) {
    }

    private final List<Line> lines = new ArrayList<>();

    /** A heading in Courier-Bold, wrapped like a line. */
    void heading(String text) {
        add(true, text, CONTINUED);
    }

    /** A line of text, wrapped at {@link #WIDTH} characters, its continuation lines marked ({@link #wrap}). */
    void line(String text) {
        add(false, text, CONTINUED);
    }

    /**
     * A line of the service's own fixed text, built from constants only, such as the statement: wrapped like
     * {@link #line}, but its continuation lines carry no mark, so it reads verbatim ({@link #wrapFixed}). For that
     * text only: never for customer text, nor for a line that holds any, where the mark is what keeps a value from
     * posing as a line of its own.
     */
    void fixedLine(String text) {
        add(false, text, "");
    }

    /** An empty line. */
    void blank() {
        lines.add(new Line(false, ""));
    }

    private void add(boolean bold, String text, String mark) {
        Objects.requireNonNull(text, "text");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                throw new IllegalArgumentException(REFUSED);
            }
        }
        for (String part : wrap(text, mark)) {
            lines.add(new Line(bold, part));
        }
    }

    /**
     * {@code text} cut into lines of at most {@link #WIDTH} characters: at the last space that fits, or inside a word
     * that has no such space. Each continuation line starts with the text's own leading spaces and two more (at most
     * half a line), then {@link #CONTINUED}, so that what follows a break, customer text included, never reads as a
     * line of its own; spaces at a break and at the end are dropped.
     */
    static List<String> wrap(String text) {
        return wrap(text, CONTINUED);
    }

    /**
     * {@code text} cut as {@link #wrap} cuts it, with the same hang but no mark: for {@link #fixedLine}, the
     * service's own fixed text, only.
     */
    static List<String> wrapFixed(String text) {
        return wrap(text, "");
    }

    private static List<String> wrap(String text, String mark) {
        String hang = " ".repeat(Math.min(leadingSpaces(text) + HANG, WIDTH / 2)) + mark;
        List<String> parts = new ArrayList<>();
        String line = text;
        int start = leadingSpaces(text);
        while (line.length() > WIDTH) {
            int space = line.lastIndexOf(' ', WIDTH);
            int end = space > start ? space : WIDTH;
            parts.add(line.substring(0, end).stripTrailing());
            String rest = line.substring(end).stripLeading();
            if (rest.isEmpty()) {
                return parts;
            }
            line = hang + rest;
            start = hang.length();
        }
        parts.add(line.stripTrailing());
        return parts;
    }

    private static int leadingSpaces(String text) {
        int n = 0;
        while (n < text.length() && text.charAt(n) == ' ') {
            n++;
        }
        return n;
    }

    /** The PDF: the lines laid out on pages first, so that every page knows the page count; then the file. */
    byte[] finish(Instant created) {
        Objects.requireNonNull(created, "created");
        List<List<Line>> pages = new ArrayList<>();
        for (int from = 0; from < lines.size(); from += LINES_PER_PAGE) {
            pages.add(lines.subList(from, Math.min(lines.size(), from + LINES_PER_PAGE)));
        }
        if (pages.isEmpty()) {
            pages.add(List.of());
        }

        ObjectTable pdf = new ObjectTable();
        pdf.add(CATALOG, "<< /Type /Catalog /Pages " + PAGES + " 0 R >>");
        StringBuilder kids = new StringBuilder();
        for (int k = 0; k < pages.size(); k++) {
            kids.append(k == 0 ? "" : " ").append(FIRST_PAGE + 2 * k).append(" 0 R");
        }
        pdf.add(PAGES, "<< /Type /Pages /Kids [" + kids + "] /Count " + pages.size() + " >>");
        pdf.add(REGULAR, font("Courier"));
        pdf.add(BOLD, font("Courier-Bold"));
        pdf.add(INFO, "<< /Producer (witnyx-cloud) /CreationDate (" + PDF_DATE.format(created) + ") >>");
        for (int k = 0; k < pages.size(); k++) {
            int page = FIRST_PAGE + 2 * k;
            pdf.add(page, "<< /Type /Page /Parent " + PAGES + " 0 R /MediaBox [0 0 " + PAGE_WIDTH + " " + PAGE_HEIGHT
                    + "] /Resources << /Font << /F1 " + REGULAR + " 0 R /F2 " + BOLD + " 0 R >> >> /Contents "
                    + (page + 1) + " 0 R >>");
            String content = content(pages.get(k), k + 1, pages.size());
            pdf.add(page + 1, "<< /Length " + content.length() + " >>\nstream\n" + content + "\nendstream");
        }
        return pdf.finish();
    }

    private static String font(String name) {
        return "<< /Type /Font /Subtype /Type1 /BaseFont /" + name + " /Encoding /WinAnsiEncoding >>";
    }

    /** One page's text: the lines from the top, each font set when it changes, then the page number. */
    private static String content(List<Line> page, int number, int count) {
        StringBuilder s = new StringBuilder();
        s.append("BT\n").append(LEADING).append(" TL\n").append(MARGIN).append(' ').append(TOP).append(" Td\n");
        Boolean bold = null;
        for (int i = 0; i < page.size(); i++) {
            Line line = page.get(i);
            if (i > 0) {
                s.append("T*\n");
            }
            if (line.text().isEmpty()) {
                continue;
            }
            if (!Boolean.valueOf(line.bold()).equals(bold)) {
                bold = line.bold();
                s.append(bold ? "/F2 " : "/F1 ").append(FONT_SIZE).append(" Tf\n");
            }
            s.append('(').append(escape(line.text())).append(") Tj\n");
        }
        s.append("ET\n");
        s.append("BT\n/F1 ").append(FONT_SIZE).append(" Tf\n").append(MARGIN).append(' ').append(FOOTER)
                .append(" Td\n(page ").append(number).append(" of ").append(count).append(") Tj\nET");
        return s.toString();
    }

    /** A PDF literal string's body: a backslash before each backslash and parenthesis. */
    private static String escape(String text) {
        StringBuilder s = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\' || c == '(' || c == ')') {
                s.append('\\');
            }
            s.append(c);
        }
        return s.toString();
    }

    /** The numbered objects, written in order with their byte offsets, then the table and the trailer. */
    private static final class ObjectTable {

        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final List<Integer> offsets = new ArrayList<>();

        ObjectTable() {
            out.writeBytes(HEADER);
        }

        void add(int number, String body) {
            if (number != offsets.size() + 1) {
                throw new IllegalStateException("objects are written in number order");
            }
            offsets.add(out.size());
            write(number + " 0 obj\n" + body + "\nendobj\n");
        }

        byte[] finish() {
            int xref = out.size();
            StringBuilder table = new StringBuilder();
            table.append("xref\n0 ").append(offsets.size() + 1).append('\n');
            table.append("0000000000 65535 f \n");
            for (int offset : offsets) {
                table.append(String.format(Locale.ROOT, "%010d 00000 n \n", offset));
            }
            table.append("trailer\n<< /Size ").append(offsets.size() + 1).append(" /Root ").append(CATALOG)
                    .append(" 0 R /Info ").append(INFO).append(" 0 R >>\nstartxref\n").append(xref)
                    .append("\n%%EOF\n");
            write(table.toString());
            return out.toByteArray();
        }

        private void write(String text) {
            out.writeBytes(text.getBytes(StandardCharsets.US_ASCII));
        }
    }
}
