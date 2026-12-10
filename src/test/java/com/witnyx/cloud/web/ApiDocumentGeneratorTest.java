package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.context.support.StaticApplicationContext;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link ApiDocument} on small sample controllers of its own (plan C5A, amendment A26), so that a later endpoint
 * with a shape the real controllers do not have yet is described correctly: nullable members, lists, nested records,
 * enums, forms, {@code 201} and {@code 204}. The samples have {@code @RequestMapping} but no stereotype, so no
 * Spring context scans them into the application: each test registers them in a context of its own.
 */
class ApiDocumentGeneratorTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String ID = "/api/v1/sample/things/{thingId}";

    enum Level { LOW, HIGH }

    record Part(String label, @Nullable Instant at) {
    }

    record Thing(UUID id, String name, int count, long total, boolean flag, LocalDate day, Duration took,
                 @Nullable String note, @Nullable Part part, List<Part> parts, List<String> tags, Level level,
                 @Nullable Level maybeLevel, @Nullable Long next, List<@Nullable String> holes) {
    }

    record Wrapper(Thing thing) {
    }

    record NewThing(String name) {
    }

    record SampleForm(String scope, @Nullable UUID service, @Nullable LocalDate from, @Nullable String text) {
    }

    @RequestMapping("/api/v1/sample")
    public static class Things {

        @GetMapping(path = "/things/{thingId}", produces = "application/json")
        public Thing one(@AuthenticationPrincipal WebUser user, @PathVariable("thingId") UUID thingId,
                         @RequestParam(name = "limit", defaultValue = "50") int limit,
                         @RequestParam(name = "before", required = false) @Nullable Long before,
                         @RequestParam(name = "state", defaultValue = "open") String state,
                         @RequestParam(name = "q") String query,
                         @RequestParam(name = "verbose", defaultValue = "false") boolean verbose) {
            return null;
        }

        @GetMapping(path = "/wrappers", produces = "application/json")
        public Wrapper wrapper() {
            return null;
        }

        @GetMapping(path = "/parts", produces = "application/json")
        public List<Part> parts() {
            return null;
        }

        @PostMapping(path = "/things", produces = "application/json")
        @ResponseStatus(HttpStatus.CREATED)
        public Thing add(@AuthenticationPrincipal WebUser user, @RequestBody NewThing body) {
            return null;
        }

        @DeleteMapping(path = "/things/{thingId}")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        public void remove(@AuthenticationPrincipal WebUser user, @PathVariable UUID thingId) {
        }

        @PutMapping(path = "/things/{thingId}/mark", produces = "application/json")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        public void mark(@PathVariable("thingId") UUID thingId) {
        }

        @PostMapping(path = "/forms", consumes = "application/x-www-form-urlencoded", produces = "application/zip")
        public void form(@AuthenticationPrincipal WebUser user, @ModelAttribute @Nullable SampleForm form,
                         BindingResult binding, HttpServletResponse response) {
        }

        @GetMapping(path = "/plain/{name}", produces = "application/json")
        public NewThing plain(@PathVariable String name) {
            return null;
        }
    }

    @RequestMapping("/api/v1/deploys")
    public static class Uploads {

        @PostMapping(produces = "application/json")
        public Part upload(@RequestBody NewThing body) {
            return null;
        }
    }

    @RequestMapping("/elsewhere")
    public static class Elsewhere {

        @GetMapping(path = "/page", produces = "application/json")
        public Part page() {
            return null;
        }
    }

    @Test
    void aSampleControllerGivesTheDocumentTheOpenApiHeaderAndOneOperationPerHandler() {
        JsonNode document = document(new Things());

        assertThat(document.get("openapi").asString()).isEqualTo("3.1.0");
        assertThat(document.get("info").toString()).startsWith("{\"title\":\"Witnyx liability evidence API\","
                + "\"version\":\"1\",\"description\":");
        assertThat(document.get("servers").toString()).isEqualTo("[{\"url\":\"/\"}]");
        assertThat(ApiDocumentTest.operations(document)).containsExactly(
                "post /api/v1/sample/forms",
                "get /api/v1/sample/parts",
                "get /api/v1/sample/plain/{name}",
                "post /api/v1/sample/things",
                "delete /api/v1/sample/things/{thingId}",
                "get /api/v1/sample/things/{thingId}",
                "put /api/v1/sample/things/{thingId}/mark",
                "get /api/v1/sample/wrappers");
        assertThat(document.get("paths").get(ID).get("get").get("operationId").asString())
                .isEqualTo("things_one");
        assertThat(document.get("paths").get(ID).get("get").get("tags").toString()).isEqualTo("[\"things\"]");
    }

    @Test
    void theUploadAndPathsOutsideTheApiAreLeftOut() {
        JsonNode document = document(new Things(), new Uploads(), new Elsewhere());

        assertThat(document.get("paths").propertyNames()).noneMatch(path -> path.contains("deploys"))
                .noneMatch(path -> path.contains("elsewhere"));
    }

    @Test
    void everyMemberIsRequiredAndAMemberMarkedNullableAlsoAllowsNull() {
        JsonNode thing = component("Thing");
        List<String> members = new ArrayList<>(thing.get("properties").propertyNames());

        assertThat(members).containsExactly("id", "name", "count", "total", "flag", "day", "took", "note", "part",
                "parts", "tags", "level", "maybeLevel", "next", "holes");
        assertThat(strings(thing.get("required"))).isEqualTo(members);
        assertThat(property(thing, "note")).isEqualTo("{\"type\":[\"string\",\"null\"]}");
        assertThat(property(thing, "next")).isEqualTo("{\"type\":[\"integer\",\"null\"],\"format\":\"int64\"}");
        assertThat(property(thing, "part"))
                .isEqualTo("{\"oneOf\":[{\"$ref\":\"#/components/schemas/Part\"},{\"type\":\"null\"}]}");
        assertThat(property(thing, "name")).isEqualTo("{\"type\":\"string\"}");
    }

    @Test
    void theScalarTypesHaveTheirFormats() {
        JsonNode thing = component("Thing");

        assertThat(property(thing, "id")).isEqualTo("{\"type\":\"string\",\"format\":\"uuid\"}");
        assertThat(property(thing, "count")).isEqualTo("{\"type\":\"integer\",\"format\":\"int32\"}");
        assertThat(property(thing, "total")).isEqualTo("{\"type\":\"integer\",\"format\":\"int64\"}");
        assertThat(property(thing, "flag")).isEqualTo("{\"type\":\"boolean\"}");
        assertThat(property(thing, "day")).isEqualTo("{\"type\":\"string\",\"format\":\"date\"}");
        assertThat(property(thing, "took")).isEqualTo("{\"type\":\"string\"}");
        assertThat(property(component("Part"), "at"))
                .isEqualTo("{\"type\":[\"string\",\"null\"],\"format\":\"date-time\"}");
    }

    @Test
    void aListIsAnArrayOfItsItemsAndAListOfRecordsMakesTheRecordAComponent() {
        JsonNode thing = component("Thing");

        assertThat(property(thing, "tags")).isEqualTo("{\"type\":\"array\",\"items\":{\"type\":\"string\"}}");
        assertThat(property(thing, "parts"))
                .isEqualTo("{\"type\":\"array\",\"items\":{\"$ref\":\"#/components/schemas/Part\"}}");
        assertThat(property(thing, "holes"))
                .isEqualTo("{\"type\":\"array\",\"items\":{\"type\":[\"string\",\"null\"]}}");
        assertThat(strings(component("Part").get("required"))).containsExactly("label", "at");
    }

    @Test
    void aNestedRecordIsOneComponentOfItsOwnAndTheComponentsAreSorted() {
        JsonNode document = document(new Things());

        assertThat(property(document.get("components").get("schemas").get("Wrapper"), "thing"))
                .isEqualTo("{\"$ref\":\"#/components/schemas/Thing\"}");
        assertThat(document.get("components").get("schemas").propertyNames()).containsExactly("ApiError",
                "ApiErrorBody", "NewThing", "Part", "SampleForm", "Thing", "Wrapper");
    }

    @Test
    void aRecordNestedInARecordIsNamedAfterBoth() {
        JsonNode body = component("ApiErrorBody");

        assertThat(strings(body.get("required"))).containsExactly("code", "message");
        assertThat(component("ApiError").get("properties").get("error").toString())
                .isEqualTo("{\"$ref\":\"#/components/schemas/ApiErrorBody\"}");
    }

    @Test
    void anEnumIsAStringWithItsConstantsAndANullableOneAllowsNullInBoth() {
        JsonNode thing = component("Thing");

        assertThat(property(thing, "level")).isEqualTo("{\"type\":\"string\",\"enum\":[\"LOW\",\"HIGH\"]}");
        assertThat(property(thing, "maybeLevel"))
                .isEqualTo("{\"type\":[\"string\",\"null\"],\"enum\":[\"LOW\",\"HIGH\",null]}");
    }

    @Test
    void pathAndQueryParametersSayWhetherTheyAreRequiredAndTheirDefaults() {
        JsonNode parameters = operation(ID, "get").get("parameters");

        assertThat(parameters.get(0).toString()).isEqualTo("{\"name\":\"thingId\",\"in\":\"path\","
                + "\"required\":true,\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}");
        assertThat(parameters.get(1).toString()).isEqualTo("{\"name\":\"limit\",\"in\":\"query\","
                + "\"required\":false,\"schema\":{\"type\":\"integer\",\"format\":\"int32\",\"default\":50}}");
        assertThat(parameters.get(2).toString()).isEqualTo("{\"name\":\"before\",\"in\":\"query\","
                + "\"required\":false,\"schema\":{\"type\":\"integer\",\"format\":\"int64\"}}");
        assertThat(parameters.get(3).toString()).isEqualTo("{\"name\":\"state\",\"in\":\"query\","
                + "\"required\":false,\"schema\":{\"type\":\"string\",\"default\":\"open\"}}");
        assertThat(parameters.get(4).toString()).isEqualTo("{\"name\":\"q\",\"in\":\"query\","
                + "\"required\":true,\"schema\":{\"type\":\"string\"}}");
        assertThat(parameters.get(5).toString()).isEqualTo("{\"name\":\"verbose\",\"in\":\"query\","
                + "\"required\":false,\"schema\":{\"type\":\"boolean\",\"default\":false}}");
        assertThat(parameters.size()).isEqualTo(6);
    }

    @Test
    void aPathParameterTakesItsNameFromTheParameterWhenTheAnnotationHasNone() {
        assertThat(operation("/api/v1/sample/plain/{name}", "get").get("parameters").toString())
                .isEqualTo("[{\"name\":\"name\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]");
        assertThat(operation(ID, "delete").get("parameters").get(0).get("name").asString()).isEqualTo("thingId");
    }

    @Test
    void thePrincipalTheResponseAndTheBindingResultAreNotParameters() {
        JsonNode form = operation("/api/v1/sample/forms", "post");

        assertThat(form.has("parameters")).isFalse();
        assertThat(operation("/api/v1/sample/things", "post").has("parameters")).isFalse();
    }

    @Test
    void aJsonBodyIsRequiredAndReferencesItsRecord() {
        assertThat(operation("/api/v1/sample/things", "post").get("requestBody").toString()).isEqualTo(
                "{\"required\":true,\"content\":{\"application/json\":"
                        + "{\"schema\":{\"$ref\":\"#/components/schemas/NewThing\"}}}}");
    }

    @Test
    void aFormIsUrlEncodedAndOnlyItsNonNullableMembersAreRequired() {
        JsonNode operation = operation("/api/v1/sample/forms", "post");
        JsonNode form = component("SampleForm");

        assertThat(operation.get("requestBody").get("content").toString()).isEqualTo(
                "{\"application/x-www-form-urlencoded\":{\"schema\":{\"$ref\":\"#/components/schemas/SampleForm\"}}}");
        assertThat(operation.get("requestBody").get("description").asString())
                .isEqualTo("Form fields; the CSRF token goes in the _csrf field.");
        assertThat(strings(form.get("required"))).containsExactly("scope");
        assertThat(property(form, "service")).isEqualTo("{\"type\":\"string\",\"format\":\"uuid\"}");
        assertThat(property(form, "from")).isEqualTo("{\"type\":\"string\",\"format\":\"date\"}");
        assertThat(property(form, "text")).isEqualTo("{\"type\":\"string\"}");
    }

    @Test
    void aVoidHandlerWithAZipAnswersABinaryFile() {
        JsonNode ok = operation("/api/v1/sample/forms", "post").get("responses").get("200");

        assertThat(ok.get("description").asString()).isEqualTo("OK");
        assertThat(ok.get("content").toString())
                .isEqualTo("{\"application/zip\":{\"schema\":{\"type\":\"string\",\"format\":\"binary\"}}}");
    }

    @Test
    void theSuccessStatusComesFromResponseStatusAndTheAnswerIsTheReturnedRecord() {
        JsonNode created = operation("/api/v1/sample/things", "post").get("responses");
        JsonNode read = operation(ID, "get").get("responses");

        assertThat(created.get("201").toString()).isEqualTo("{\"description\":\"Created\",\"content\":"
                + "{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/Thing\"}}}}");
        assertThat(created.has("200")).isFalse();
        assertThat(read.get("200").get("description").asString()).isEqualTo("OK");
        assertThat(operation("/api/v1/sample/parts", "get").get("responses").get("200").get("content").toString())
                .isEqualTo("{\"application/json\":{\"schema\":{\"type\":\"array\",\"items\":"
                        + "{\"$ref\":\"#/components/schemas/Part\"}}}}");
    }

    @Test
    void aNoContentAnswerHasNoBodyEvenWhenTheHandlerProducesJson() {
        assertThat(operation(ID, "delete").get("responses").get("204").toString())
                .isEqualTo("{\"description\":\"No Content\"}");
        assertThat(operation(ID + "/mark", "put").get("responses").get("204").toString())
                .isEqualTo("{\"description\":\"No Content\"}");
    }

    @Test
    void theErrorAnswersFollowTheShapeOfTheOperation() {
        assertThat(statuses(ID, "get")).containsExactly("200", "400", "401", "404", "406", "500");
        assertThat(statuses("/api/v1/sample/things", "post")).containsExactly("201", "400", "401", "403", "406", "500");
        assertThat(statuses(ID, "delete")).containsExactly("204", "400", "401", "403", "404", "500");
        assertThat(statuses("/api/v1/sample/wrappers", "get")).containsExactly("200", "401", "406", "500");
        assertThat(statuses("/api/v1/sample/forms", "post"))
                .containsExactly("200", "400", "401", "403", "404", "406", "500");
        assertThat(statuses("/api/v1/sample/plain/{name}", "get")).containsExactly("200", "401", "404", "406", "500");
    }

    @Test
    void anErrorAnswerIsASharedComponentThatNamesItsCodeAndReferencesApiError() {
        JsonNode document = document(new Things());
        JsonNode responses = operation("/api/v1/sample/things", "post").get("responses");

        assertThat(responses.get("403").toString()).isEqualTo("{\"$ref\":\"#/components/responses/csrf\"}");
        assertThat(operation(ID, "get").get("responses").get("401").toString())
                .isEqualTo("{\"$ref\":\"#/components/responses/unauthenticated\"}");
        assertThat(document.get("components").get("responses").propertyNames()).containsExactly("bad_request",
                "csrf", "internal", "not_acceptable", "not_found", "unauthenticated");
        assertThat(document.get("components").get("responses").get("csrf").toString())
                .isEqualTo("{\"description\":\"The error answer; its code is csrf.\",\"content\":"
                        + "{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/ApiError\"}}}}");
    }

    @Test
    void theDocumentHasTheSessionCookieAsItsSecurityScheme() {
        JsonNode document = document(new Things());

        assertThat(document.get("components").get("securitySchemes").toString())
                .isEqualTo("{\"session\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"__Host-witnyx\"}}");
        assertThat(document.get("security").toString()).isEqualTo("[{\"session\":[]}]");
    }

    @Test
    void theTextIsTwoSpaceIndentedEndsWithANewlineAndIsTheSameEveryTime() {
        String text = ApiDocument.generate(handlers(new Things()));

        assertThat(text).isEqualTo(ApiDocument.generate(handlers(new Things()))).endsWith("}\n")
                .doesNotEndWith("\n\n").doesNotContain("\t").startsWith("{\n  \"openapi\": \"3.1.0\",\n  \"info\": {\n");
        assertThat(text.lines().filter(line -> !line.isEmpty()))
                .allMatch(line -> (line.length() - line.stripLeading().length()) % 2 == 0);
    }

    @Test
    void theWriterEscapesQuotesBackslashesAndNonAsciiCharacters() {
        char backslash = (char) 92;

        assertThat(ApiDocument.Json.write(Map.of("k", "a\"b" + backslash + "c\ndé")))
                .isEqualTo("{\n  \"k\": \"a" + backslash + "\"b" + backslash + backslash + "c" + backslash + "nd"
                        + backslash + "u00e9\"\n}");
        assertThat(ApiDocument.Json.write(List.of())).isEqualTo("[]");
        assertThat(ApiDocument.Json.write(Map.of())).isEqualTo("{}");
    }

    @RequestMapping("/api/v1/bad")
    public static class LooseParameter {

        @GetMapping(path = "/loose", produces = "application/json")
        public Part loose(String untagged) {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class NoProduces {

        @GetMapping(path = "/silent")
        public Part silent() {
            return null;
        }
    }

    record WithMap(Map<String, String> byName) {
    }

    @RequestMapping("/api/v1/bad")
    public static class MapMember {

        @GetMapping(path = "/map", produces = "application/json")
        public WithMap map() {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class BothKinds {

        @PostMapping(path = "/json", produces = "application/json")
        public Part json(@RequestBody SampleForm body) {
            return null;
        }

        @PostMapping(path = "/form", consumes = "application/x-www-form-urlencoded", produces = "application/json")
        public Part form(@ModelAttribute SampleForm form) {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class ReadWithBody {

        @GetMapping(path = "/body", produces = "application/json")
        public Part body(@RequestBody NewThing body) {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class NoContentWithValue {

        @DeleteMapping(path = "/gone")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        public Part gone() {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class ErrorStatus {

        @GetMapping(path = "/moved", produces = "application/json")
        @ResponseStatus(HttpStatus.NOT_FOUND)
        public Part moved() {
            return null;
        }
    }

    @RequestMapping("/api/v1/bad")
    public static class FormWithoutConsumes {

        @PostMapping(path = "/form", produces = "application/json")
        public Part form(@ModelAttribute SampleForm form) {
            return null;
        }
    }

    @Test
    void whatTheGeneratorCannotDescribeFailsInsteadOfBeingGuessed() {
        assertFails(new LooseParameter(), "cannot describe the parameter untagged");
        assertFails(new NoProduces(), "a handler that returns a value needs produces = application/json");
        assertFails(new MapMember(), "cannot describe the type java.util.Map");
        assertFails(new BothKinds(), "SampleForm is used as a JSON record and as a form");
        assertFails(new ReadWithBody(), "a body on GET is not described");
        assertFails(new NoContentWithValue(), "a 204 handler must return void");
        assertFails(new ErrorStatus(), "@ResponseStatus must be a success status");
        assertFails(new FormWithoutConsumes(), "a form needs a record and consumes application/x-www-form-urlencoded");
    }

    @Test
    void anExtraErrorAddsItsCodeToItsStatus() {
        assertThat(ApiDocument.EXTRA_ERRORS).containsOnlyKeys("POST /api/v1/services", "POST /api/v1/exports",
                "GET /api/v1/signup", "POST /api/v1/signup", "POST /api/v1/services/{serviceId}/keys",
                "GET /api/v1/services", "GET /api/v1/services/{serviceId}",
                "GET /api/v1/services/{serviceId}/timeline", "GET /api/v1/findings",
                "GET /api/v1/findings/{findingId}");
        assertThat(ApiDocument.EXTRA_ERRORS.get("POST /api/v1/exports"))
                .containsExactly(ApiErrorCode.BUSY, ApiErrorCode.INTEGRITY, ApiErrorCode.HISTORY_TOO_LARGE);
        assertThat(ApiDocument.EXTRA_ERRORS.get("GET /api/v1/services"))
                .containsExactly(ApiErrorCode.HISTORY_TOO_LARGE);
    }

    private static void assertFails(Object controller, String message) {
        assertThatThrownBy(() -> ApiDocument.generate(handlers(controller)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(message);
    }

    private static Map<RequestMappingInfo, HandlerMethod> handlers(Object... controllers) {
        StaticApplicationContext context = new StaticApplicationContext();
        for (Object controller : controllers) {
            context.getBeanFactory().registerSingleton(controller.getClass().getName(), controller);
        }
        context.refresh();
        RequestMappingHandlerMapping mapping = new RequestMappingHandlerMapping() {
            @Override
            protected boolean isHandler(Class<?> beanType) {
                // Spring needs @Controller, which component scanning would pick up in every test context
                return beanType.isAnnotationPresent(RequestMapping.class);
            }
        };
        mapping.setApplicationContext(context);
        mapping.afterPropertiesSet();
        return mapping.getHandlerMethods();
    }

    private static JsonNode document(Object... controllers) {
        return JSON.readTree(ApiDocument.generate(handlers(controllers)));
    }

    private static JsonNode component(String name) {
        return document(new Things()).get("components").get("schemas").get(name);
    }

    private static JsonNode operation(String path, String method) {
        return document(new Things()).get("paths").get(path).get(method);
    }

    private static List<String> statuses(String path, String method) {
        return new ArrayList<>(operation(path, method).get("responses").propertyNames());
    }

    private static String property(JsonNode schema, String name) {
        return schema.get("properties").get(name).toString();
    }

    private static List<String> strings(JsonNode array) {
        List<String> strings = new ArrayList<>();
        array.forEach(item -> strings.add(item.asString()));
        return strings;
    }
}
