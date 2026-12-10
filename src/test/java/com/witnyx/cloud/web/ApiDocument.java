package com.witnyx.cloud.web;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.core.MethodParameter;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.ValueConstants;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;

import java.lang.reflect.AnnotatedParameterizedType;
import java.lang.reflect.AnnotatedType;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Builds the web app's OpenAPI 3.1 document from Spring's own mappings (plan C5A, ruling 18 and amendment A26).
 * springdoc is not used: it needs Jackson 2's YAML module at start, which plan C2 keeps off every classpath. This
 * class is test code: it reads {@code RequestMappingHandlerMapping.getHandlerMethods()} in a running context, so
 * the document describes the controllers that really answer, and {@code ApiDocumentTest} compares it with the
 * committed {@code web/openapi.json}, from which the web app's client types are generated.
 *
 * <p>What it describes: every handler under {@code /api/v1/} except {@code /api/v1/deploys} (the upload's contract
 * is written elsewhere). For each operation, the path and query parameters, the JSON body or the form, the success
 * answer and the {@link ApiError} answers it can give, each a reference to one shared answer in
 * {@code components.responses}, named after its codes. What it reads:
 * <ul>
 *   <li>a response status from {@code @ResponseStatus} (200 without it);</li>
 *   <li>a JSON answer from the return type, and a binary one from a non-JSON {@code produces} on a {@code void}
 *       handler;</li>
 *   <li>nullable members from JSpecify's {@code @Nullable}, a TYPE_USE annotation, read through
 *       {@link RecordComponent#getAnnotatedType()};</li>
 *   <li>the {@link ApiErrorCode}s an operation can give from its shape (see {@link #errors}), plus
 *       {@link #EXTRA_ERRORS} for what only the handler's code knows.</li>
 * </ul>
 *
 * <p>A parameter, return type or member it cannot describe is an {@link IllegalStateException}, never a guess: a
 * later endpoint that needs a new rule fails the document test until the rule is written here. The output is
 * deterministic: paths, methods, statuses and components are sorted, properties keep the record's order, and the
 * text has two-space indentation and a final newline.
 */
final class ApiDocument {

    /** The title of the document. */
    static final String TITLE = "Witnyx liability evidence API";

    /** Every documented path starts with this. */
    static final String PREFIX = "/api/v1/";

    /** The upload endpoint, documented elsewhere. */
    static final String UPLOAD = "/api/v1/deploys";

    /**
     * Error answers that only a handler's code can know, by {@code "METHOD /path"}. Every key must name a
     * documented operation ({@code ApiDocumentTest} checks it), so an entry cannot go stale unnoticed.
     */
    static final Map<String, List<ApiErrorCode>> EXTRA_ERRORS = Map.ofEntries(
            Map.entry("POST /api/v1/services", List.of(ApiErrorCode.NAME_TAKEN, ApiErrorCode.LIMIT_REACHED)),
            Map.entry("POST /api/v1/services/{serviceId}/keys", List.of(ApiErrorCode.LIMIT_REACHED)),
            Map.entry("POST /api/v1/exports",
                    List.of(ApiErrorCode.BUSY, ApiErrorCode.INTEGRITY, ApiErrorCode.HISTORY_TOO_LARGE)),
            // the routes that read the tenant's history (plan M9d, scan F1)
            Map.entry("GET /api/v1/services", List.of(ApiErrorCode.HISTORY_TOO_LARGE)),
            Map.entry("GET /api/v1/services/{serviceId}", List.of(ApiErrorCode.HISTORY_TOO_LARGE)),
            Map.entry("GET /api/v1/services/{serviceId}/timeline", List.of(ApiErrorCode.HISTORY_TOO_LARGE)),
            Map.entry("GET /api/v1/findings", List.of(ApiErrorCode.HISTORY_TOO_LARGE)),
            Map.entry("GET /api/v1/findings/{findingId}", List.of(ApiErrorCode.HISTORY_TOO_LARGE)),
            Map.entry("GET /api/v1/signup", List.of(ApiErrorCode.NOT_FOUND)),
            Map.entry("POST /api/v1/signup", List.of(ApiErrorCode.NOT_FOUND, ApiErrorCode.BETA_FULL,
                    ApiErrorCode.SIGN_IN_AGAIN, ApiErrorCode.VERSIONS_CHANGED)));

    private static final char BACKSLASH = (char) 92;

    private static final String JSON = MediaType.APPLICATION_JSON_VALUE;
    private static final String FORM = MediaType.APPLICATION_FORM_URLENCODED_VALUE;

    private static final String DESCRIPTION = "The web app's API. Every JSON answer is sent with Cache-Control: "
            + "no-store. A change (POST, PUT or DELETE) needs the CSRF token, the value of the __Host-XSRF-TOKEN "
            + "cookie, in the X-XSRF-TOKEN header, or in the _csrf field of a form. A method that a path does not "
            + "offer is answered 405 method_not_allowed, and any answer can be 500 internal. The upload endpoint, "
            + "POST /api/v1/deploys, is not described here.";

    private final Map<String, Object> schemas = new TreeMap<>();
    private final Map<String, Object> errorAnswers = new TreeMap<>();
    private final Map<String, Class<?>> owners = new HashMap<>();
    private final Map<String, String> kinds = new HashMap<>();
    private final Set<String> operationIds = new TreeSet<>();

    private ApiDocument() {
    }

    /**
     * The document for {@code handlers}, as JSON text.
     *
     * @param handlers the mapping's handler methods
     * @return the document, with two-space indentation and a final newline
     * @throws IllegalStateException when a documented handler has something this class cannot describe
     */
    static String generate(Map<RequestMappingInfo, HandlerMethod> handlers) {
        return Json.write(new ApiDocument().document(handlers)) + "\n";
    }

    private Map<String, Object> document(Map<RequestMappingInfo, HandlerMethod> handlers) {
        Map<String, Map<String, Object>> paths = new TreeMap<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : handlers.entrySet()) {
            RequestMappingInfo info = entry.getKey();
            if (info.getPathPatternsCondition() == null) {
                throw new IllegalStateException("a mapping without path patterns cannot be described");
            }
            for (String path : info.getPathPatternsCondition().getPatternValues()) {
                if (!path.startsWith(PREFIX) || path.equals(UPLOAD) || path.startsWith(UPLOAD + "/")) {
                    continue;
                }
                Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
                if (methods.isEmpty()) {
                    throw new IllegalStateException("a mapping without a method cannot be described: " + path);
                }
                for (RequestMethod method : methods) {
                    Map<String, Object> item = paths.computeIfAbsent(path, key -> new TreeMap<>());
                    String name = method.name().toLowerCase(Locale.ROOT);
                    if (item.put(name, operation(info, entry.getValue(), method, path)) != null) {
                        throw new IllegalStateException("two handlers for " + method + " " + path);
                    }
                }
            }
        }
        Map<String, Object> securitySchemes = obj("session", obj("type", "apiKey", "in", "cookie",
                "name", WebSecurity.SESSION_COOKIE));
        Map<String, Object> components = obj("schemas", schemas, "responses", errorAnswers,
                "securitySchemes", securitySchemes);
        return obj("openapi", "3.1.0",
                "info", obj("title", TITLE, "version", "1", "description", DESCRIPTION),
                "servers", List.of(obj("url", "/")),
                "security", List.of(obj("session", List.of())),
                "paths", paths,
                "components", components);
    }

    private Map<String, Object> operation(RequestMappingInfo info, HandlerMethod handler, RequestMethod method,
                                          String path) {
        Method java = handler.getMethod();
        String controller = handler.getBeanType().getSimpleName().replaceFirst("Controller$", "");
        String operationId = Character.toLowerCase(controller.charAt(0)) + controller.substring(1) + "_"
                + java.getName();
        if (!operationIds.add(operationId)) {
            throw new IllegalStateException("two operations are named " + operationId);
        }
        List<Object> parameters = new ArrayList<>();
        Map<String, Object> body = null;
        Shape shape = new Shape();
        for (MethodParameter methodParameter : handler.getMethodParameters()) {
            Parameter parameter = methodParameter.getParameter();
            PathVariable pathVariable = AnnotatedElementUtils.findMergedAnnotation(parameter, PathVariable.class);
            RequestParam requestParam = AnnotatedElementUtils.findMergedAnnotation(parameter, RequestParam.class);
            if (pathVariable != null) {
                String name = name(pathVariable.name(), parameter);
                Map<String, Object> schema = scalar(parameter.getParameterizedType(), path);
                parameters.add(obj("name", name, "in", "path", "required", true, "schema", schema));
                shape.pathParameters++;
                shape.needsValidInput |= !String.class.equals(parameter.getType());
                shape.hasIds |= UUID.class.equals(parameter.getType());
            } else if (requestParam != null) {
                parameters.add(queryParameter(requestParam, parameter, path));
                shape.queryParameters++;
                shape.hasIds |= UUID.class.equals(parameter.getType());
            } else if (AnnotatedElementUtils.findMergedAnnotation(parameter, RequestBody.class) != null) {
                requireWrite(method, path);
                Map<String, Object> schema = schema(parameter.getParameterizedType(), parameter.getAnnotatedType(),
                        false, "json");
                body = obj("required", true, "content", obj(JSON, obj("schema", schema)));
                shape.bodies++;
            } else if (AnnotatedElementUtils.findMergedAnnotation(parameter, ModelAttribute.class) != null) {
                requireWrite(method, path);
                if (!info.getConsumesCondition().getConsumableMediaTypes().contains(MediaType.valueOf(FORM))
                        || !parameter.getType().isRecord()) {
                    throw new IllegalStateException("a form needs a record and consumes " + FORM + ": " + path);
                }
                Map<String, Object> schema = schema(parameter.getType(), parameter.getAnnotatedType(), false, "form");
                body = obj("description", "Form fields; the CSRF token goes in the _csrf field.", "required", true,
                        "content", obj(FORM, obj("schema", schema)));
                shape.bodies++;
                for (RecordComponent component : parameter.getType().getRecordComponents()) {
                    shape.hasIds |= UUID.class.equals(component.getType());
                }
            } else if (!ignored(parameter)) {
                throw new IllegalStateException("cannot describe the parameter " + parameter.getName() + " of "
                        + java.getName() + ": annotate it, or teach ApiDocument to skip it");
            }
        }
        if (shape.bodies > 1) {
            throw new IllegalStateException("more than one body: " + path);
        }

        Map<String, Object> operation = new LinkedHashMap<>();
        operation.put("operationId", operationId);
        operation.put("tags", List.of(controller.toLowerCase(Locale.ROOT)));
        if (!parameters.isEmpty()) {
            operation.put("parameters", parameters);
        }
        if (body != null) {
            operation.put("requestBody", body);
        }
        operation.put("responses", responses(info, java, method, path, shape));
        return operation;
    }

    private static void requireWrite(RequestMethod method, String path) {
        if (method == RequestMethod.GET || method == RequestMethod.DELETE) {
            throw new IllegalStateException("a body on " + method + " is not described: " + path);
        }
    }

    private static boolean ignored(Parameter parameter) {
        Class<?> type = parameter.getType();
        return parameter.isAnnotationPresent(AuthenticationPrincipal.class)
                || ServletRequest.class.isAssignableFrom(type)
                || ServletResponse.class.isAssignableFrom(type)
                || BindingResult.class.isAssignableFrom(type)
                || Principal.class.isAssignableFrom(type);
    }

    private static String name(String declared, Parameter parameter) {
        if (!declared.isEmpty()) {
            return declared;
        }
        if (!parameter.isNamePresent()) {
            throw new IllegalStateException("parameter names are not compiled in: name every parameter");
        }
        return parameter.getName();
    }

    private Map<String, Object> queryParameter(RequestParam annotation, Parameter parameter, String path) {
        boolean hasDefault = !ValueConstants.DEFAULT_NONE.equals(annotation.defaultValue());
        Map<String, Object> schema = scalar(parameter.getParameterizedType(), path);
        if (hasDefault) {
            schema.put("default", defaultValue(schema, annotation.defaultValue(), path));
        }
        boolean required = annotation.required() && !hasDefault && !parameter.getAnnotatedType()
                .isAnnotationPresent(Nullable.class);
        return obj("name", name(annotation.name(), parameter), "in", "query", "required", required,
                "schema", schema);
    }

    private static Object defaultValue(Map<String, Object> schema, String text, String path) {
        return switch (String.valueOf(schema.get("type"))) {
            case "integer" -> Long.parseLong(text);
            case "boolean" -> Boolean.parseBoolean(text);
            case "string" -> text;
            default -> throw new IllegalStateException("a default of this type is not described: " + path);
        };
    }

    /** The shape of an operation's input, which decides the error answers it can give. */
    private static final class Shape {
        int pathParameters;
        int queryParameters;
        int bodies;
        boolean needsValidInput;
        boolean hasIds;
    }

    private Map<String, Object> responses(RequestMappingInfo info, Method java, RequestMethod method, String path,
                                          Shape shape) {
        Map<String, Object> responses = new TreeMap<>();
        ResponseStatus status = AnnotatedElementUtils.findMergedAnnotation(java, ResponseStatus.class);
        HttpStatus success = status == null ? HttpStatus.OK : status.code();
        if (success.value() >= 300) {
            throw new IllegalStateException("@ResponseStatus must be a success status: " + path);
        }
        List<String> produces = info.getProducesCondition().getProducibleMediaTypes().stream()
                .map(MediaType::toString).toList();
        Map<String, Object> answer = obj("description", success.getReasonPhrase());
        boolean none = java.getReturnType() == void.class || java.getReturnType() == Void.class;
        if (success == HttpStatus.NO_CONTENT) {
            if (!none) {
                throw new IllegalStateException("a 204 handler must return void: " + path);
            }
        } else if (none) {
            Map<String, Object> content = new TreeMap<>();
            for (String type : produces) {
                if (type.equals(JSON)) {
                    throw new IllegalStateException("a void handler cannot produce JSON: " + path);
                }
                content.put(type, obj("schema", obj("type", "string", "format", "binary")));
            }
            if (!content.isEmpty()) {
                answer.put("content", content);
            }
        } else {
            if (!produces.equals(List.of(JSON))) {
                throw new IllegalStateException("a handler that returns a value needs produces = " + JSON
                        + ": " + path);
            }
            Map<String, Object> schema = schema(java.getGenericReturnType(), java.getAnnotatedReturnType(), false,
                    "json");
            answer.put("content", obj(JSON, obj("schema", schema)));
        }
        responses.put(String.valueOf(success.value()), answer);
        for (Map.Entry<Integer, Set<ApiErrorCode>> error : errors(info, method, path, shape, produces).entrySet()) {
            List<String> codes = error.getValue().stream().map(ApiErrorCode::code).toList();
            String name = String.join("_or_", codes);
            errorAnswers.putIfAbsent(name, obj(
                    "description", "The error answer; its code is " + String.join(" or ", codes) + ".",
                    "content", obj(JSON, obj("schema", schema(ApiError.class, null, false, "json")))));
            responses.put(String.valueOf(error.getKey()), obj("$ref", "#/components/responses/" + name));
        }
        return responses;
    }

    /**
     * The error answers an operation can give, by status. They come from its shape, because the web chain and
     * Spring MVC give them whatever the handler does:
     * <ul>
     *   <li>{@code 401 unauthenticated} and {@code 500 internal}: all;</li>
     *   <li>{@code 403 csrf}: a change (POST, PUT, DELETE, PATCH);</li>
     *   <li>{@code 400 bad_request}: a query parameter, a body or a form, or a path parameter that is not text
     *       (an id that is not an id);</li>
     *   <li>{@code 404 not_found}: a path parameter, or an id as a query parameter or form field (the id may
     *       belong to no one);</li>
     *   <li>{@code 406 not_acceptable}: a handler with {@code produces}.</li>
     * </ul>
     * {@link #EXTRA_ERRORS} adds what the handler's own code gives, such as {@code 409 name_taken}.
     */
    private static Map<Integer, Set<ApiErrorCode>> errors(RequestMappingInfo info, RequestMethod method, String path,
                                                          Shape shape, List<String> produces) {
        Map<Integer, Set<ApiErrorCode>> errors = new TreeMap<>();
        List<ApiErrorCode> codes = new ArrayList<>();
        codes.add(ApiErrorCode.UNAUTHENTICATED);
        codes.add(ApiErrorCode.INTERNAL);
        if (method != RequestMethod.GET && method != RequestMethod.HEAD && method != RequestMethod.OPTIONS) {
            codes.add(ApiErrorCode.CSRF);
        }
        if (shape.queryParameters > 0 || shape.bodies > 0 || shape.needsValidInput) {
            codes.add(ApiErrorCode.BAD_REQUEST);
        }
        if (shape.pathParameters > 0 || shape.hasIds) {
            codes.add(ApiErrorCode.NOT_FOUND);
        }
        if (!produces.isEmpty()) {
            codes.add(ApiErrorCode.NOT_ACCEPTABLE);
        }
        codes.addAll(EXTRA_ERRORS.getOrDefault(method + " " + path, List.of()));
        for (ApiErrorCode code : codes) {
            errors.computeIfAbsent(code.status(), status -> new TreeSet<>()).add(code);
        }
        return errors;
    }

    /** A schema for a path or query parameter: text, a number, a boolean, an id, a date or an enum. */
    private Map<String, Object> scalar(Type type, String path) {
        Map<String, Object> schema = base(type, null, "json");
        if (schema.containsKey("$ref") || "array".equals(schema.get("type")) || "object".equals(schema.get("type"))) {
            throw new IllegalStateException("a parameter must be a plain value: " + path);
        }
        return schema;
    }

    /**
     * The schema of {@code type}. A record is a component and the schema is a reference to it. A nullable type
     * allows {@code null} as well.
     *
     * @param kind {@code json} for an answer or a JSON body; {@code form} for a form, where a missing field is
     *             absent rather than {@code null}
     */
    private Map<String, Object> schema(Type type, @Nullable AnnotatedType annotated, boolean nullable, String kind) {
        Map<String, Object> base = base(type, annotated, kind);
        boolean allowsNull = nullable || annotated != null && annotated.isAnnotationPresent(Nullable.class);
        if (!allowsNull || kind.equals("form")) {
            return base;
        }
        if (base.containsKey("$ref")) {
            return obj("oneOf", List.of(base, obj("type", "null")));
        }
        Map<String, Object> schema = new LinkedHashMap<>(base);
        schema.put("type", List.of(base.get("type"), "null"));
        if (base.get("enum") instanceof List<?> values) {
            List<Object> withNull = new ArrayList<>(values);
            withNull.add(null);
            schema.put("enum", withNull);
        }
        return schema;
    }

    private Map<String, Object> base(Type type, @Nullable AnnotatedType annotated, String kind) {
        if (type instanceof ParameterizedType parameterized && parameterized.getRawType() == List.class) {
            if (kind.equals("form")) {
                throw new IllegalStateException("a list in a form is not described");
            }
            AnnotatedType item = annotated instanceof AnnotatedParameterizedType parameterizedAnnotation
                    ? parameterizedAnnotation.getAnnotatedActualTypeArguments()[0] : null;
            return obj("type", "array", "items", schema(parameterized.getActualTypeArguments()[0], item, false, kind));
        }
        if (!(type instanceof Class<?> raw)) {
            throw new IllegalStateException("cannot describe the type " + type.getTypeName());
        }
        if (raw == String.class) {
            return obj("type", "string");
        } else if (raw == UUID.class) {
            return obj("type", "string", "format", "uuid");
        } else if (raw == Instant.class) {
            return obj("type", "string", "format", "date-time");
        } else if (raw == LocalDate.class) {
            return obj("type", "string", "format", "date");
        } else if (raw == Duration.class) {
            return obj("type", "string");
        } else if (raw == int.class || raw == Integer.class) {
            return obj("type", "integer", "format", "int32");
        } else if (raw == long.class || raw == Long.class) {
            return obj("type", "integer", "format", "int64");
        } else if (raw == boolean.class || raw == Boolean.class) {
            return obj("type", "boolean");
        } else if (raw.isEnum()) {
            List<Object> names = new ArrayList<>();
            for (Object constant : raw.getEnumConstants()) {
                names.add(((Enum<?>) constant).name());
            }
            return obj("type", "string", "enum", names);
        } else if (raw.isRecord()) {
            return obj("$ref", "#/components/schemas/" + component(raw, kind));
        }
        throw new IllegalStateException("cannot describe the type " + raw.getName());
    }

    /**
     * Registers a record as a component and returns its name: the record's simple name, with the enclosing record's
     * name in front of a nested record's ({@code ApiError.Body} is {@code ApiErrorBody}). Every member is required,
     * in the record's order. A form's record is the exception: a member that may be absent is not required, because
     * a browser cannot send {@code null}.
     */
    private String component(Class<?> record, String kind) {
        Class<?> outer = record.getEnclosingClass();
        String name = outer != null && outer.isRecord() ? outer.getSimpleName() + record.getSimpleName()
                : record.getSimpleName();
        Class<?> owner = owners.putIfAbsent(name, record);
        if (owner != null && owner != record) {
            throw new IllegalStateException("two records are named " + name);
        }
        String known = kinds.putIfAbsent(name, kind);
        if (known != null) {
            if (!known.equals(kind)) {
                throw new IllegalStateException(name + " is used as a JSON record and as a form");
            }
            return name;
        }
        Map<String, Object> properties = new LinkedHashMap<>();
        List<String> required = new ArrayList<>();
        for (RecordComponent component : record.getRecordComponents()) {
            AnnotatedType annotated = component.getAnnotatedType();
            properties.put(component.getName(), schema(component.getGenericType(), annotated, false, kind));
            if (!kind.equals("form") || !annotated.isAnnotationPresent(Nullable.class)) {
                required.add(component.getName());
            }
        }
        Map<String, Object> schema = obj("type", "object", "properties", properties);
        if (!required.isEmpty()) {
            schema.put("required", required);
        }
        schemas.put(name, schema);
        return name;
    }

    private static Map<String, Object> obj(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    /** A writer for the few JSON values the document holds: maps, lists, text, numbers, booleans and null. */
    static final class Json {

        private Json() {
        }

        static String write(Object value) {
            StringBuilder out = new StringBuilder();
            write(value, 0, out);
            return out.toString();
        }

        private static void write(@Nullable Object value, int depth, StringBuilder out) {
            if (value == null) {
                out.append("null");
            } else if (value instanceof Map<?, ?> map) {
                if (map.isEmpty()) {
                    out.append("{}");
                    return;
                }
                out.append("{\n");
                int left = map.size();
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    indent(depth + 1, out);
                    text((String) entry.getKey(), out);
                    out.append(": ");
                    write(entry.getValue(), depth + 1, out);
                    out.append(--left > 0 ? ",\n" : "\n");
                }
                indent(depth, out);
                out.append('}');
            } else if (value instanceof List<?> list) {
                if (list.isEmpty()) {
                    out.append("[]");
                    return;
                }
                out.append("[\n");
                for (int i = 0; i < list.size(); i++) {
                    indent(depth + 1, out);
                    write(list.get(i), depth + 1, out);
                    out.append(i < list.size() - 1 ? ",\n" : "\n");
                }
                indent(depth, out);
                out.append(']');
            } else if (value instanceof String text) {
                text(text, out);
            } else if (value instanceof Number || value instanceof Boolean) {
                out.append(value);
            } else {
                throw new IllegalStateException("cannot write " + value.getClass().getName());
            }
        }

        private static void indent(int depth, StringBuilder out) {
            out.append("  ".repeat(depth));
        }

        private static void text(String text, StringBuilder out) {
            out.append('"');
            for (char c : text.toCharArray()) {
                switch (c) {
                    case '"' -> out.append(BACKSLASH).append('"');
                    case BACKSLASH -> out.append(BACKSLASH).append(BACKSLASH);
                    case '\n' -> out.append(BACKSLASH).append('n');
                    case '\t' -> out.append(BACKSLASH).append('t');
                    default -> {
                        if (c < ' ' || c > '~') {
                            out.append(BACKSLASH).append('u').append(String.format("%04x", (int) c));
                        } else {
                            out.append(c);
                        }
                    }
                }
            }
            out.append('"');
        }
    }
}
