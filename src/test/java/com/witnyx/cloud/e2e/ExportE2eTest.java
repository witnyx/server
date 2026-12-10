package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Download;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.tenant.TenantInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Exporting a service's period from its page, in a real browser (plan C5A, rulings 17 and 21, amendments A15 to A17):
 * the form opens a new tab, the browser saves the zip as it arrives, and the zip holds its checksums and the
 * {@code export} entry by the person. The one log line of the export names the zip's SHA-256, which the owner uses to
 * confirm a handover.
 */
@ExtendWith(OutputCaptureExtension.class)
class ExportE2eTest extends BrowserTest {

    @Autowired
    private EvidenceLog evidence;

    @Test
    void aServicePeriodDownloadsAsAZipWithItsChecksumsAndThePersonsExportEntry(CapturedOutput output)
            throws IOException {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "shop-api").id();
        DeployReceipt deploy = fixtures.deploy(tenant.id(), service, "production", "pkg:npm/left-pad@1.3.0");
        // The period ends now, at the latest, and its end is not included: a second later, the deploy is inside it.
        clock.advance(Duration.ofSeconds(1));
        UUID identity = signInAsANewPerson(tenant.id());
        link("shop-api").click();
        assertThat(heading("Export a dossier")).isVisible();
        // First without the days: the page refuses, and no tab opens. The export after the correction must still
        // carry the CSRF token, which React once wrote back to empty on the render that took the message away (R5).
        button("Export dossier").click();
        assertThat(page.getByRole(AriaRole.ALERT)).hasText("Choose the first day (From).");
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        page.getByLabel("From", new Page.GetByLabelOptions().setExact(true)).fill(today.toString());
        page.getByLabel("To", new Page.GetByLabelOptions().setExact(true)).fill(today.toString());

        Download[] saved = new Download[1];
        Page tab = page.waitForPopup(() -> saved[0] = page.waitForDownload(() -> button("Export dossier").click()));

        // The form posts into a new tab (amendment A16). Chromium saves the answer from there as a download, which
        // Playwright reports on the page that opened the tab; that page stays where it was.
        assertThat(tab.opener() == page).as("the new tab was opened by the service page").isTrue();
        Download download = saved[0];
        assertThat(page.getByRole(AriaRole.ALERT)).hasCount(0);

        // A period whose last day is today ends now, so the folder's end day is today (amendment A15).
        String folder = "dossier-" + service + "-" + today + "-" + today;
        assertThat(download.failure()).isNull();
        assertThat(download.suggestedFilename()).isEqualTo(folder + ".zip");
        byte[] zip;
        try (InputStream in = download.createReadStream()) {
            zip = in.readAllBytes();
        }
        Map<String, byte[]> files = unzip(zip);
        assertThat(files).containsKeys(folder + "/SHA256SUMS", folder + "/dossier.json",
                folder + "/artefacts/" + deploy.sbomSha256());

        EvidenceEntry export = scope.call(tenant.id(), () -> evidence.head(tenant.evidenceChainId())).orElseThrow();
        assertThat(export.type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(export.actor()).isEqualTo("user:" + identity);
        assertThat(export.subject()).containsEntry("checksums", Sha256.hex(files.get(folder + "/SHA256SUMS")));
        List<String> entries = new String(files.get(folder + "/evidence/entries.jsonl"), StandardCharsets.UTF_8)
                .lines().toList();
        assertThat(entries.getLast()).isEqualTo(export.canonical());

        assertThat(output.getAll().lines().filter(line -> line.contains("dossier export: tenant " + tenant.id())))
                .singleElement().satisfies(line -> assertThat(line).endsWith("export entry " + export.seq() + ", "
                        + files.size() + " files, " + zip.length + " bytes, zip sha256 " + Sha256.hex(zip)));
        assertThat(heading("Export a dossier")).isVisible();
        assertThat(page).hasURL(baseUrl() + "/services/" + service);
    }

    /** Every file of the zip by its name, in order; folders are left out. */
    private static Map<String, byte[]> unzip(byte[] zip) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                if (!entry.isDirectory()) {
                    files.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return files;
    }
}
