package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The API document of plan C5A (ruling 18, interface 7 and amendment A26): the OpenAPI 3.1 document that
 * {@link ApiDocument} builds from the running application's own mappings must be the committed
 * {@code web/openapi.json}, from which the web app's client types are generated. A controller change that moves
 * the API fails here until the file is refreshed and committed, and the web build then fails until the generated
 * client is refreshed too. {@link ApiDocumentGeneratorTest} tests the generator itself. It runs with sign-up on
 * ({@link SignUpWebTest}), so the document holds the sign-up's address (plan M7), which answers only then.
 */
class ApiDocumentTest extends SignUpWebTest {

    /** The committed document, relative to the project's root, where Maven runs the tests. */
    static final Path FILE = Path.of("web", "openapi.json");

    /** Set to {@code true} to rewrite {@link #FILE} instead of comparing with it. */
    static final String WRITE = "witnyx.openapi.write";

    static final String REFRESH = "web/openapi.json is not the document the controllers describe. Refresh it with "
            + "mvn -o -q verify -Dtest=ApiDocumentTest -Dsurefire.failIfNoSpecifiedTests=false "
            + "-Dwitnyx.openapi.write=true, read the change, and commit it with the controller change.";

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mapping;

    @Test
    void theCommittedDocumentIsTheOneTheControllersDescribe() throws IOException {
        String generated = ApiDocument.generate(mapping.getHandlerMethods());
        if (Boolean.getBoolean(WRITE)) {
            Files.createDirectories(FILE.getParent());
            Files.writeString(FILE, generated);
            return;
        }
        if (!Files.isRegularFile(FILE)) {
            throw new AssertionError(REFRESH);
        }
        String committed = Files.readString(FILE);
        if (!committed.equals(generated)) {
            throw new AssertionError(REFRESH + " The first difference is at line " + firstDifference(committed,
                    generated) + ".");
        }
    }

    @Test
    void theDocumentDescribesTheEndpointsOfThePlanAndNotTheUpload() {
        List<String> operations = operations(document());

        assertThat(operations).containsExactly(
                "post /api/v1/exports",
                "get /api/v1/exports/availability",
                "get /api/v1/findings",
                "get /api/v1/findings/{findingId}",
                "get /api/v1/instance",
                "get /api/v1/me",
                "get /api/v1/services",
                "post /api/v1/services",
                "get /api/v1/services/{serviceId}",
                "delete /api/v1/services/{serviceId}/alert-subscription",
                "put /api/v1/services/{serviceId}/alert-subscription",
                "get /api/v1/services/{serviceId}/keys",
                "post /api/v1/services/{serviceId}/keys",
                "delete /api/v1/services/{serviceId}/keys/{prefix}",
                "get /api/v1/services/{serviceId}/timeline",
                "get /api/v1/signup",
                "post /api/v1/signup",
                "delete /api/v1/summary-subscription",
                "put /api/v1/summary-subscription");
    }

    @Test
    void everyAnswerRecordOfTheControllersIsAComponentAndEveryMemberIsRequired() {
        JsonNode schemas = document().get("components").get("schemas");

        assertThat(schemas.propertyNames()).containsExactly("ApiError", "ApiErrorBody", "DeployView",
                "EnvironmentView", "ExportAvailability", "ExportForm", "FindingDetail", "FindingEvent",
                "FindingList", "FindingSummary", "GapView", "InstanceView", "KeyList", "KeyView", "KnownWhenView", "MeView",
                "NewKeyView", "NewService", "NewWorkspace", "ResponseView", "ServiceDetail", "ServiceList",
                "ServiceSummary", "SignUpTerms", "TenantView", "Timeline", "TimelineEvent");
        for (var schema : schemas.properties()) {
            if (schema.getKey().equals("ExportForm")) {
                continue; // a form: members that may be absent are not required
            }
            List<String> members = new ArrayList<>(schema.getValue().get("properties").propertyNames());
            List<String> required = new ArrayList<>();
            schema.getValue().get("required").forEach(name -> required.add(name.asString()));
            assertThat(required).as(schema.getKey() + " requires all its members").isEqualTo(members);
        }
    }

    @Test
    void theNullableMembersOfTheControllersAreTheOnesTheTasksListed() {
        JsonNode schemas = document().get("components").get("schemas");
        List<String> nullable = new ArrayList<>();
        for (var schema : schemas.properties()) {
            for (var member : schema.getValue().get("properties").properties()) {
                String text = member.getValue().toString();
                if (text.contains("\"null\"")) {
                    nullable.add(schema.getKey() + "." + member.getKey());
                }
            }
        }

        assertThat(nullable).containsExactlyInAnyOrder(
                "DeployView.commit", "DeployView.reportedAt",
                "FindingEvent.actorName", "FindingEvent.detail",
                "FindingSummary.closedAt", "FindingSummary.packageUrl",
                "GapView.commit", "GapView.failedAt", "GapView.reason",
                "InstanceView.operatorContact",
                "KeyView.revokedAt",
                "NewWorkspace.termsVersion", "NewWorkspace.dpaVersion",
                "ResponseView.acknowledgedAt", "ResponseView.closedAt", "ResponseView.firstAlertAt",
                "ResponseView.timeToAcknowledge", "ResponseView.timeToFix",
                "Timeline.nextBefore", "TimelineEvent.deploy", "TimelineEvent.gap");
    }

    @Test
    void theErrorAnswersOfSomeOperationsAreWhatTheTasksTested() {
        JsonNode paths = document().get("paths");

        assertThat(statuses(paths, "/api/v1/services", "get")).containsExactly("200", "401", "406", "500", "503");
        assertThat(statuses(paths, "/api/v1/services", "post"))
                .containsExactly("201", "400", "401", "403", "406", "409", "500");
        assertThat(statuses(paths, "/api/v1/services/{serviceId}", "get"))
                .containsExactly("200", "400", "401", "404", "406", "500", "503");
        assertThat(paths.get("/api/v1/services").get("get").get("responses").get("503").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/history_too_large\"}");
        assertThat(statuses(paths, "/api/v1/findings", "get"))
                .contains("503");
        assertThat(statuses(paths, "/api/v1/services/{serviceId}/alert-subscription", "put"))
                .containsExactly("204", "400", "401", "403", "404", "406", "500");
        assertThat(statuses(paths, "/api/v1/services/{serviceId}/keys/{prefix}", "delete"))
                .containsExactly("204", "400", "401", "403", "404", "500");
        assertThat(statuses(paths, "/api/v1/exports", "post"))
                .containsExactly("200", "400", "401", "403", "404", "406", "500", "503");
        JsonNode answers = document().get("components").get("responses");
        assertThat(paths.get("/api/v1/exports").get("post").get("responses").get("503").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/busy_or_history_too_large_or_integrity\"}");
        assertThat(answers.get("busy_or_history_too_large_or_integrity").get("description").asString())
                .isEqualTo("The error answer; its code is busy or history_too_large or integrity.");
        assertThat(paths.get("/api/v1/services").get("post").get("responses").get("409").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/name_taken_or_limit_reached\"}");
        assertThat(paths.get("/api/v1/services/{serviceId}/keys").get("post").get("responses").get("409").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/limit_reached\"}");
        assertThat(statuses(paths, "/api/v1/signup", "get")).containsExactly("200", "401", "404", "406", "500");
        assertThat(statuses(paths, "/api/v1/signup", "post"))
                .containsExactly("201", "400", "401", "403", "404", "406", "409", "500");
        assertThat(paths.get("/api/v1/signup").get("post").get("responses").get("409").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/beta_full_or_sign_in_again_or_versions_changed\"}");
        assertThat(answers.propertyNames()).containsExactly("bad_request", "beta_full_or_sign_in_again_or_versions_changed",
                "busy_or_history_too_large_or_integrity", "csrf", "history_too_large", "internal", "limit_reached", "name_taken_or_limit_reached",
                "not_acceptable", "not_found", "unauthenticated");
    }

    @Test
    void theExportIsAFormThatAnswersAZipAndKeysAreCreatedWithNoBody() {
        JsonNode paths = document().get("paths");
        JsonNode export = paths.get("/api/v1/exports").get("post");

        assertThat(export.get("requestBody").get("content").propertyNames())
                .containsExactly("application/x-www-form-urlencoded");
        assertThat(export.get("responses").get("200").get("content").get("application/zip").get("schema").toString())
                .isEqualTo("{\"type\":\"string\",\"format\":\"binary\"}");
        JsonNode create = paths.get("/api/v1/services/{serviceId}/keys").get("post");
        assertThat(create.has("requestBody")).isFalse();
        assertThat(create.get("responses").get("201").get("content").get("application/json").get("schema").toString())
                .isEqualTo("{\"$ref\":\"#/components/schemas/NewKeyView\"}");
    }

    @Test
    void everyExtraErrorNamesAnOperationTheDocumentDescribes() {
        List<String> operations = operations(document());

        for (String key : ApiDocument.EXTRA_ERRORS.keySet()) {
            String[] parts = key.split(" ");
            assertThat(operations).as(key).contains(parts[0].toLowerCase() + " " + parts[1]);
        }
    }

    private JsonNode document() {
        return JSON.readTree(ApiDocument.generate(mapping.getHandlerMethods()));
    }

    /** The operations as {@code method path}: paths in order, and the methods of one path in order. */
    static List<String> operations(JsonNode document) {
        List<String> operations = new ArrayList<>();
        for (var path : document.get("paths").properties()) {
            for (var method : path.getValue().properties()) {
                operations.add(method.getKey() + " " + path.getKey());
            }
        }
        return operations;
    }

    private static List<String> statuses(JsonNode paths, String path, String method) {
        return new ArrayList<>(paths.get(path).get(method).get("responses").propertyNames());
    }

    private static int firstDifference(String committed, String generated) {
        String[] a = committed.split("\n", -1);
        String[] b = generated.split("\n", -1);
        for (int i = 0; i < Math.min(a.length, b.length); i++) {
            if (!a[i].equals(b[i])) {
                return i + 1;
            }
        }
        return Math.min(a.length, b.length) + 1;
    }
}
