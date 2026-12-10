package com.witnyx.cloud.dossier;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.text.PDFTextStripper;
import org.assertj.core.data.Offset;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The hand-written PDF (ruling 12), read back with PDFBox and, for the cross-reference table and the stream
 * lengths that PDFBox would repair without a word, parsed byte by byte here.
 */
class PdfWriterTest {

    private static final Instant CREATED = Instant.parse("2026-11-17T10:00:00.123Z");

    @Test
    void writesAnA4PdfThatPdfBoxReads() throws IOException {
        PdfWriter writer = new PdfWriter();
        writer.heading("Evidence record");
        writer.line("first line");
        writer.blank();
        writer.line("  indented line");

        byte[] pdf = writer.finish(CREATED);

        assertThat(new String(pdf, 0, 9, StandardCharsets.US_ASCII)).isEqualTo("%PDF-1.7\n");
        assertThat(new String(pdf, pdf.length - 6, 6, StandardCharsets.US_ASCII)).isEqualTo("%%EOF\n");
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(document.getVersion()).isEqualTo(1.7f);
            assertThat(document.getNumberOfPages()).isEqualTo(1);
            PDPage page = document.getPage(0);
            assertThat(page.getMediaBox().getWidth()).isEqualTo(PDRectangle.A4.getWidth(), Offset.offset(0.5f));
            assertThat(page.getMediaBox().getHeight()).isEqualTo(PDRectangle.A4.getHeight(), Offset.offset(0.5f));
            assertThat(page.getResources().getFont(COSName.getPDFName("F1")).getName()).isEqualTo("Courier");
            assertThat(page.getResources().getFont(COSName.getPDFName("F2")).getName()).isEqualTo("Courier-Bold");
            PDDocumentInformation info = document.getDocumentInformation();
            assertThat(info.getProducer()).isEqualTo("witnyx-cloud");
            assertThat(info.getCreationDate().toInstant()).isEqualTo(Instant.parse("2026-11-17T10:00:00Z"));
            assertThat(document.getDocument().getTrailer().containsKey(COSName.ID)).isFalse();
            assertThat(normalised(text(document)))
                    .isEqualTo("Evidence record first line indented line page 1 of 1");
        }
        assertThat(ascii(pdf)).contains("/F2 9 Tf\n(Evidence record) Tj\n").contains("/F1 9 Tf\n(first line) Tj\n")
                .contains("/CreationDate (D:20261117100000Z)").doesNotContain("/ID");
    }

    @Test
    void putsAsManyLinesOnAPageAsFitAndNumbersThePages() throws IOException {
        PdfWriter writer = new PdfWriter();
        for (int i = 1; i <= 2 * PdfWriter.LINES_PER_PAGE + 1; i++) {
            writer.line("line " + i);
        }

        try (PDDocument document = Loader.loadPDF(writer.finish(CREATED))) {
            assertThat(document.getNumberOfPages()).isEqualTo(3);
            assertThat(normalised(text(document, 1))).startsWith("line 1 line 2 ")
                    .endsWith("line " + PdfWriter.LINES_PER_PAGE + " page 1 of 3");
            assertThat(normalised(text(document, 2))).startsWith("line " + (PdfWriter.LINES_PER_PAGE + 1) + " ")
                    .endsWith(" page 2 of 3");
            assertThat(normalised(text(document, 3)))
                    .isEqualTo("line " + (2 * PdfWriter.LINES_PER_PAGE + 1) + " page 3 of 3");
        }
        assertThat(PdfWriter.LINES_PER_PAGE).isEqualTo(67);
    }

    @Test
    void writesOnePageWhenThereIsNoText() throws IOException {
        try (PDDocument document = Loader.loadPDF(new PdfWriter().finish(CREATED))) {
            assertThat(document.getNumberOfPages()).isEqualTo(1);
            assertThat(normalised(text(document))).isEqualTo("page 1 of 1");
        }
    }

    @Test
    void escapesParenthesesAndBackslashes() throws IOException {
        PdfWriter writer = new PdfWriter();
        writer.line("a (b) c\\d )( \\\\");

        byte[] pdf = writer.finish(CREATED);

        assertThat(ascii(pdf)).contains("(a \\(b\\) c\\\\d \\)\\( \\\\\\\\) Tj");
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(text(document)).contains("a (b) c\\d )( \\\\");
        }
    }

    /**
     * Words wrap at spaces within 90 characters; a word longer than a line is cut; a continuation hangs two spaces
     * deeper and is marked "| ", so it never reads as a line of its own.
     */
    @Test
    void wrapsAtNinetyCharacters() throws IOException {
        String words = "word ".repeat(30).strip();
        String longWord = "x".repeat(200);

        assertThat(PdfWriter.wrap(words))
                .containsExactly("word ".repeat(18).strip(), "  | " + "word ".repeat(12).strip());
        assertThat(PdfWriter.wrap(longWord))
                .containsExactly("x".repeat(90), "  | " + "x".repeat(86), "  | " + "x".repeat(24));
        assertThat(PdfWriter.wrap("    " + words))
                .containsExactly("    " + "word ".repeat(17).strip(), "      | " + "word ".repeat(13).strip());
        assertThat(PdfWriter.wrap(" ".repeat(60) + words).get(1)).startsWith(" ".repeat(45) + "| word");
        List<String> value = PdfWriter.wrap("  service \"" + "y ".repeat(50) + "\"");
        assertThat(value).hasSize(2);
        assertThat(value.get(0)).startsWith("  service \"y y");
        assertThat(value.get(1)).startsWith("    | y y").endsWith("y \"");
        assertThat(PdfWriter.wrap("x".repeat(90))).containsExactly("x".repeat(90));
        assertThat(PdfWriter.wrap("")).containsExactly("");
        assertThat(PdfWriter.wrap("ends in spaces" + " ".repeat(100))).containsExactly("ends in spaces");

        PdfWriter writer = new PdfWriter();
        writer.line(words);
        writer.heading(longWord);
        try (PDDocument document = Loader.loadPDF(writer.finish(CREATED))) {
            List<String> lines = text(document).lines().map(String::strip).filter(l -> !l.isEmpty()).toList();
            assertThat(lines).allSatisfy(line -> assertThat(line.length()).isLessThanOrEqualTo(PdfWriter.WIDTH));
            assertThat(lines).hasSize(6).endsWith("page 1 of 1");
        }
    }

    /**
     * The service's own fixed text wraps by the same rule, with the same hang, but without the mark, so that it
     * reads verbatim; the same checks apply to it.
     */
    @Test
    void wrapsFixedTextWithoutTheMark() throws IOException {
        String words = "word ".repeat(30).strip();

        assertThat(PdfWriter.wrapFixed(words))
                .containsExactly("word ".repeat(18).strip(), "  " + "word ".repeat(12).strip());
        assertThat(PdfWriter.wrapFixed("x".repeat(200)))
                .containsExactly("x".repeat(90), "  " + "x".repeat(88), "  " + "x".repeat(22));
        assertThat(PdfWriter.wrapFixed("   " + words))
                .containsExactly("   " + "word ".repeat(17).strip(), "     " + "word ".repeat(13).strip());
        assertThat(PdfWriter.wrapFixed(" ".repeat(60) + words).get(1)).isEqualTo(" ".repeat(45) + "word ".repeat(9)
                .strip());
        assertThat(PdfWriter.wrapFixed("short")).containsExactly("short");

        PdfWriter writer = new PdfWriter();
        writer.fixedLine(words);
        writer.line(words);
        try (PDDocument document = Loader.loadPDF(writer.finish(CREATED))) {
            assertThat(text(document).lines().map(String::strip).filter(l -> !l.isEmpty()).toList()).containsExactly(
                    "word ".repeat(18).strip(), "word ".repeat(12).strip(),
                    "word ".repeat(18).strip(), "| " + "word ".repeat(12).strip(), "page 1 of 1");
        }
        assertThatThrownBy(() -> writer.fixedLine("M" + (char) 0xFC + "ller"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("text must be printable ASCII");
        assertThatThrownBy(() -> writer.fixedLine(null)).isInstanceOf(NullPointerException.class).hasMessage("text");
    }

    @Test
    void refusesTextOutsidePrintableAscii() {
        PdfWriter writer = new PdfWriter();

        for (String text : List.of("M" + (char) 0xFC + "ller", "tab" + (char) 0x09, "esc" + (char) 0x1B,
                "del" + (char) 0x7F, "line" + (char) 0x0A, "rlo" + (char) 0x202E)) {
            assertThatThrownBy(() -> writer.line(text)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("text must be printable ASCII");
            assertThatThrownBy(() -> writer.heading(text)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("text must be printable ASCII");
        }
        assertThatThrownBy(() -> writer.line(null)).isInstanceOf(NullPointerException.class).hasMessage("text");
    }

    /**
     * Every in-use entry of the cross-reference table is 20 bytes and gives the byte offset of {@code N 0 obj};
     * {@code startxref} gives the table's offset; every stream's {@code /Length} ends exactly before
     * {@code endstream}. PDFBox rebuilds a broken table silently, so this reads the bytes itself.
     */
    @Test
    void crossReferenceOffsetsAndStreamLengthsAreExact() {
        PdfWriter writer = new PdfWriter();
        for (int i = 1; i <= PdfWriter.LINES_PER_PAGE + 5; i++) {
            writer.line("line (" + i + ")");
        }
        byte[] pdf = writer.finish(CREATED);
        String text = ascii(pdf);

        Matcher tail = Pattern.compile("startxref\n(\\d+)\n%%EOF\n$").matcher(text);
        assertThat(tail.find()).isTrue();
        int xref = Integer.parseInt(tail.group(1));
        assertThat(text.substring(xref)).startsWith("xref\n0 10\n");
        int entries = xref + "xref\n0 10\n".length();
        assertThat(text.substring(entries, entries + 20)).isEqualTo("0000000000 65535 f \n");
        for (int number = 1; number < 10; number++) {
            String entry = text.substring(entries + 20 * number, entries + 20 * number + 20);
            assertThat(entry).matches("\\d{10} 00000 n \n");
            int offset = Integer.parseInt(entry.substring(0, 10));
            assertThat(text.substring(offset)).startsWith(number + " 0 obj\n");
        }
        assertThat(text.substring(entries + 200))
                .startsWith("trailer\n<< /Size 10 /Root 1 0 R /Info 5 0 R >>\nstartxref\n" + xref + "\n%%EOF\n");

        Matcher stream = Pattern.compile("<< /Length (\\d+) >>\nstream\n").matcher(text);
        int streams = 0;
        while (stream.find()) {
            int end = stream.end() + Integer.parseInt(stream.group(1));
            assertThat(text.substring(end)).startsWith("\nendstream\nendobj\n");
            streams++;
        }
        assertThat(streams).isEqualTo(2);
    }

    @Test
    void theSameTextGivesTheSameBytes() {
        byte[] first = sample().finish(CREATED);
        byte[] second = sample().finish(CREATED);
        byte[] later = sample().finish(CREATED.plusSeconds(1));

        assertThat(first).isEqualTo(second);
        assertThat(later).isNotEqualTo(first).hasSameSizeAs(first);
        List<Integer> differing = new ArrayList<>();
        for (int i = 0; i < first.length; i++) {
            if (first[i] != later[i]) {
                differing.add(i);
            }
        }
        assertThat(differing).hasSize(1);
        assertThat(ascii(Arrays.copyOfRange(later, differing.getFirst() - 16, differing.getFirst() + 3)))
                .isEqualTo("(D:20261117100001Z)");
    }

    private static PdfWriter sample() {
        PdfWriter writer = new PdfWriter();
        writer.heading("Heading");
        for (int i = 0; i < 100; i++) {
            writer.line("line " + i + " " + "text ".repeat(i % 25));
        }
        return writer;
    }

    private static String text(PDDocument document) throws IOException {
        return new PDFTextStripper().getText(document);
    }

    private static String text(PDDocument document, int page) throws IOException {
        PDFTextStripper stripper = new PDFTextStripper();
        stripper.setStartPage(page);
        stripper.setEndPage(page);
        return stripper.getText(document);
    }

    /** PDFBox may reflow spaces: every run of white space becomes one space. */
    static String normalised(String text) {
        return text.replaceAll("\\s+", " ").strip();
    }

    /** The bytes as Latin-1, one character per byte, so string offsets are byte offsets. */
    private static String ascii(byte[] bytes) {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }
}
