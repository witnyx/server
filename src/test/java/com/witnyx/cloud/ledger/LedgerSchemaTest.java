package com.witnyx.cloud.ledger;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The ledger tables are insert-only like the evidence they derive from (rulings 16 and 25): the owner is stopped by
 * triggers, the application role by missing grants. Every row is checked, and the dedupe index keeps one row per
 * content, a NULL package key included. The tables keep their rows between tests, so every row here has its own
 * random key.
 */
class LedgerSchemaTest extends DatabaseTest {

    @Autowired
    JdbcClient jdbc;

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "UPDATE ledger_fetches SET system_seq = system_seq       | UPDATE on ledger_fetches refused",
            "DELETE FROM ledger_fetches                              | DELETE on ledger_fetches refused",
            "TRUNCATE ledger_fetches                                 | TRUNCATE on ledger_fetches refused",
            "UPDATE ledger_inputs SET observations = observations    | UPDATE on ledger_inputs refused",
            "DELETE FROM ledger_inputs                               | DELETE on ledger_inputs refused",
            "TRUNCATE ledger_inputs CASCADE                          | TRUNCATE on ledger_inputs refused",
            "UPDATE ledger_observations SET as_of = as_of            | UPDATE on ledger_observations refused",
            "DELETE FROM ledger_observations                         | DELETE on ledger_observations refused",
            "TRUNCATE ledger_observations                            | TRUNCATE on ledger_observations refused"})
    void theOwnerCannotChangeOrRemoveLedgerRows(String sql, String message) {
        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining(message + ": evidence is append-only");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE ledger_fetches SET system_seq = system_seq",
            "DELETE FROM ledger_fetches",
            "TRUNCATE ledger_fetches",
            "UPDATE ledger_inputs SET observations = observations",
            "DELETE FROM ledger_inputs",
            "TRUNCATE ledger_inputs CASCADE",
            "UPDATE ledger_observations SET as_of = as_of",
            "DELETE FROM ledger_observations",
            "TRUNCATE ledger_observations"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }

    @Test
    void theApplicationRoleHasOnlySelectAndInsert() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name LIKE 'ledger%' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> otherColumnGrants = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name || ':' || privilege_type
                        FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name LIKE 'ledger%' AND privilege_type NOT IN ('SELECT', 'INSERT')""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly(
                "ledger_fetches:INSERT", "ledger_fetches:SELECT",
                "ledger_inputs:INSERT", "ledger_inputs:SELECT",
                "ledger_observations:INSERT", "ledger_observations:SELECT");
        assertThat(otherColumnGrants).isEmpty();
    }

    /** The application appends to all three tables; the identity columns need no sequence grant. */
    @Test
    void theApplicationRoleAppendsWithoutSequenceGrants() {
        String key = "test:" + UUID.randomUUID();
        jdbc.sql(insert("ledger_fetches", fetchRow(key))).update();
        long input = jdbc.sql(insert("ledger_inputs", inputRow(key)) + " RETURNING id").query(Long.class).single();
        jdbc.sql(insert("ledger_observations", observationRow(recordId(), input))).update();

        assertThat(jdbc.sql("SELECT count(*) FROM ledger_observations WHERE input_id = ?").param(input)
                .query(Long.class).single()).isEqualTo(1);
        assertThatThrownBy(() -> jdbc.sql("SELECT nextval(pg_get_serial_sequence('ledger_inputs', 'id'))")
                .query(Long.class).single())
                .rootCause().hasMessageContaining("permission denied for sequence");
    }

    @Test
    void aFetchIsRecordedOncePerSourceAndKey() {
        String key = "test:" + UUID.randomUUID();
        ownerJdbc().sql(insert("ledger_fetches", fetchRow(key))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_fetches", fetchRow(key))).update())
                .rootCause().hasMessageContaining("ledger_fetches_pkey");
        assertThat(jdbc.sql(insert("ledger_fetches", fetchRow(key)) + " ON CONFLICT DO NOTHING").update()).isZero();
    }

    @Test
    void anInputIsRecordedOnce() {
        String key = "test:" + UUID.randomUUID();
        ownerJdbc().sql(insert("ledger_inputs", inputRow(key))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_inputs", inputRow(key))).update())
                .rootCause().hasMessageContaining("ledger_inputs_input_key_unique");
    }

    /**
     * Ruling 25: the same content of the same record from the same source and grade is one row, with or without a
     * package key, and the application's ON CONFLICT DO NOTHING skips the duplicate.
     */
    @Test
    void theDedupeIndexKeepsOneRowPerContentIncludingANullPackageKey() {
        long input = ownerInput();
        String record = recordId();
        Map<String, String> noPackage = observationRow(record, input);
        noPackage.put("package_key", "NULL");
        Map<String, String> withPackage = observationRow(record, input);
        Map<String, String> reconstructed = observationRow(record, input);
        reconstructed.put("grade", "'reconstructed'");
        Map<String, String> otherContent = observationRow(record, input);
        otherContent.put("content_sha256", "repeat('d', 64)");
        Map<String, String> laterNoPackage = observationRow(record, input);
        laterNoPackage.put("package_key", "NULL");
        laterNoPackage.put("as_of", "now() + interval '1 day'");

        ownerJdbc().sql(insert("ledger_observations", noPackage)).update();
        ownerJdbc().sql(insert("ledger_observations", withPackage)).update();
        ownerJdbc().sql(insert("ledger_observations", reconstructed)).update();
        ownerJdbc().sql(insert("ledger_observations", otherContent)).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", laterNoPackage)).update())
                .rootCause().hasMessageContaining("ledger_observations_dedupe");
        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", withPackage)).update())
                .rootCause().hasMessageContaining("ledger_observations_dedupe");
        assertThat(jdbc.sql(insert("ledger_observations", laterNoPackage) + " ON CONFLICT DO NOTHING").update())
                .isZero();
        assertThat(jdbc.sql("SELECT count(*) FROM ledger_observations WHERE record_id = ?").param(record)
                .query(Long.class).single()).isEqualTo(4);
    }

    @Test
    void anObservationNeedsAnExistingInput() {
        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", observationRow(recordId(), -1)))
                .update())
                .rootCause().hasMessageContaining("ledger_observations_input_id_fkey");
    }

    /** V13 (issue #17): upstream is empty unless written, never NULL, and kept for OSV and GitHub rows only. */
    @Test
    void upstreamIsEmptyByDefaultNeverNullAndKeptForOsvAndGitHubRowsOnly() {
        String id = recordId();
        ownerJdbc().sql(insert("ledger_observations", observationRow(id, ownerInput()))).update();
        Map<String, String> ghsa = observationRow(recordId(), ownerInput());
        ghsa.put("source", "'ghsa'");
        ghsa.put("upstream", "ARRAY['CVE-2021-44228', 'GHSA-jfh8-c2jp-5v3q']");
        Map<String, String> nullUpstream = observationRow(recordId(), ownerInput());
        nullUpstream.put("upstream", "NULL");

        assertThat(ownerJdbc().sql("SELECT cardinality(upstream) FROM ledger_observations WHERE record_id = ?")
                .param(id).query(Integer.class).single()).isZero();
        assertThat(ownerJdbc().sql(insert("ledger_observations", ghsa)).update()).isOne();
        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", nullUpstream)).update())
                .rootCause().hasMessageContaining("upstream");
        for (String source : List.of("cisa-kev", "enisa-kev", "euvd", "nvd")) {
            Map<String, String> row = observationRow(recordId(), ownerInput());
            row.put("source", "'" + source + "'");
            row.put("upstream", "ARRAY['CVE-2021-44228']");
            assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", row)).update()).as(source)
                    .rootCause().hasMessageContaining("ledger_observations_upstream_osv_only");
        }
    }

    /** V14 (issue #16): the ecosystem is NULL unless written, 1 to 200 characters, and for OSV and GitHub rows only. */
    @Test
    void theEcosystemIsNullUnlessWrittenAtMost200CharactersAndKeptForOsvAndGitHubRowsOnly() {
        String id = recordId();
        ownerJdbc().sql(insert("ledger_observations", observationRow(id, ownerInput()))).update();
        Map<String, String> ghsa = observationRow(recordId(), ownerInput());
        ghsa.put("source", "'ghsa'");
        ghsa.put("ecosystem", "'" + "e".repeat(200) + "'");

        assertThat(ownerJdbc().sql("SELECT ecosystem IS NULL FROM ledger_observations WHERE record_id = ?")
                .param(id).query(Boolean.class).single()).isTrue();
        assertThat(ownerJdbc().sql(insert("ledger_observations", ghsa)).update()).isOne();
        for (String ecosystem : List.of("''", "'" + "e".repeat(201) + "'")) {
            Map<String, String> row = observationRow(recordId(), ownerInput());
            row.put("ecosystem", ecosystem);
            assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", row)).update())
                    .as("%d characters", ecosystem.length() - 2)
                    .rootCause().hasMessageContaining("ledger_observations_ecosystem_length");
        }
        for (String source : List.of("cisa-kev", "enisa-kev", "euvd", "nvd")) {
            Map<String, String> row = observationRow(recordId(), ownerInput());
            row.put("source", "'" + source + "'");
            row.put("ecosystem", "'Debian:12'");
            assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", row)).update()).as(source)
                    .rootCause().hasMessageContaining("ledger_observations_ecosystem_osv_only");
        }
    }

    @Test
    void theLookupIndexesExist() {
        List<String> definitions = ownerJdbc().sql("""
                        SELECT indexdef FROM pg_indexes
                        WHERE tablename = 'ledger_observations' AND indexname IN (
                            'ledger_observations_dedupe', 'ledger_observations_package', 'ledger_observations_aliases')
                        ORDER BY indexname""")
                .query(String.class).list();

        assertThat(definitions).hasSize(3);
        assertThat(definitions.get(0)).contains("USING gin (aliases)");
        assertThat(definitions.get(1)).contains("CREATE UNIQUE INDEX")
                .contains("(source, grade, record_id, COALESCE(package_key, ''::text), content_sha256)");
        assertThat(definitions.get(2)).contains("USING btree (package_key)");
    }

    /** Each case sets one column of an otherwise valid row; the message names the constraint. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "source          | 'OSV'                  | ledger_fetches_source_format",
            "source          | ''                     | ledger_fetches_source_format",
            "item_key        | 'a b'                  | ledger_fetches_item_key_format",
            "item_key        | repeat('k', 301)       | ledger_fetches_item_key_format",
            "item_key        | ''                     | ledger_fetches_item_key_format",
            "artefact_sha256 | repeat('A', 64)        | ledger_fetches_artefact_hex",
            "artefact_sha256 | repeat('a', 63)        | ledger_fetches_artefact_hex",
            "system_seq      | 0                      | ledger_fetches_system_seq_positive"})
    void fetchRowsAreChecked(String column, String value, String constraint) {
        Map<String, String> row = fetchRow("test:" + UUID.randomUUID());
        row.put(column, value);

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_fetches", row)).update())
                .rootCause().hasMessageContaining(constraint);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "input_key    | ''                  | ledger_inputs_input_key_length",
            "input_key    | repeat('k', 401)    | ledger_inputs_input_key_length",
            "kind         | 'batch'             | ledger_inputs_kind_known",
            "source       | 'Cisa-Kev'          | ledger_inputs_source_format",
            "system_seq   | 0                   | ledger_inputs_system_seq_positive",
            "status       | 'failed'            | ledger_inputs_status_known",
            "reason       | 'duplicate member'  | ledger_inputs_reason_when_rejected",
            "observations | -1                  | ledger_inputs_observations_not_negative"})
    void inputRowsAreChecked(String column, String value, String constraint) {
        Map<String, String> row = inputRow("test:" + UUID.randomUUID());
        row.put(column, value);
        if (column.equals("status")) {
            // PostgreSQL tests check constraints in name order: a status that is not ok must have a reason first
            row.put("reason", "'duplicate member'");
        }

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_inputs", row)).update())
                .rootCause().hasMessageContaining(constraint);
    }

    @Test
    void aRejectedInputHasAReasonAndAnOkOneHasNone() {
        Map<String, String> rejected = inputRow("test:" + UUID.randomUUID());
        rejected.put("status", "'rejected'");
        rejected.put("reason", "'duplicate member'");
        Map<String, String> rejectedWithoutReason = inputRow("test:" + UUID.randomUUID());
        rejectedWithoutReason.put("status", "'rejected'");

        ownerJdbc().sql(insert("ledger_inputs", rejected)).update();
        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_inputs", rejectedWithoutReason)).update())
                .rootCause().hasMessageContaining("ledger_inputs_reason_when_rejected");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "source          | 'github'                      | ledger_observations_source_known",
            "source          | 'kev-history'                 | ledger_observations_source_known",
            "grade           | 'guessed'                     | ledger_observations_grade_known",
            "record_id       | '1CVE'                        | ledger_observations_record_id_format",
            "record_id       | 'CVE 2021'                    | ledger_observations_record_id_format",
            "aliases         | ARRAY['CVE-2021-44228']       | ledger_observations_aliases_hold_record",
            "aliases         | ARRAY[]::text[]               | ledger_observations_aliases_hold_record",
            "package_key     | ''                            | ledger_observations_package_key_not_empty",
            "artefact_sha256 | repeat('A', 64)               | ledger_observations_artefact_hex",
            "content_sha256  | repeat('c', 63)               | ledger_observations_content_hex",
            "system_seq      | 0                             | ledger_observations_system_seq_positive"})
    void observationRowsAreChecked(String column, String value, String constraint) {
        Map<String, String> row = observationRow(recordId(), ownerInput());
        row.put(column, value);
        if (column.equals("record_id")) {
            // PostgreSQL tests check constraints in name order, so the aliases must still hold the record
            row.put("aliases", "ARRAY[" + value + "]");
        }

        assertThatThrownBy(() -> ownerJdbc().sql(insert("ledger_observations", row)).update())
                .rootCause().hasMessageContaining(constraint);
    }

    @ParameterizedTest
    @ValueSource(strings = {"cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd"})
    void everyLedgerSourceIsAccepted(String source) {
        Map<String, String> row = observationRow(recordId(), ownerInput());
        row.put("source", "'" + source + "'");

        assertThat(ownerJdbc().sql(insert("ledger_observations", row)).update()).isEqualTo(1);
    }

    private static String insert(String table, Map<String, String> columns) {
        return "INSERT INTO " + table + " (" + String.join(", ", columns.keySet()) + ") VALUES ("
                + String.join(", ", columns.values()) + ")";
    }

    private static Map<String, String> fetchRow(String key) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("source", "'schema-test'");
        row.put("item_key", "'" + key + "'");
        row.put("artefact_sha256", "repeat('a', 64)");
        row.put("system_seq", "1");
        row.put("fetched_at", "now()");
        return row;
    }

    private static Map<String, String> inputRow(String key) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("input_key", "'" + key + "'");
        row.put("kind", "'entry'");
        row.put("source", "'schema-test'");
        row.put("system_seq", "1");
        row.put("status", "'ok'");
        row.put("reason", "NULL");
        row.put("observations", "0");
        row.put("processed_at", "now()");
        return row;
    }

    private static Map<String, String> observationRow(String recordId, long input) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("source", "'osv'");
        row.put("grade", "'observed'");
        row.put("record_id", "'" + recordId + "'");
        row.put("aliases", "ARRAY['" + recordId + "', 'CVE-2021-44228']");
        row.put("package_key", "'npm:lodash'");
        row.put("affected", "'{\"versions\":[\"4.17.20\"]}'::jsonb");
        row.put("exploited", "false");
        row.put("as_of", "now()");
        row.put("artefact_sha256", "repeat('a', 64)");
        row.put("history_ref", "NULL");
        row.put("system_seq", "1");
        row.put("content_sha256", "repeat('c', 64)");
        row.put("input_id", Long.toString(input));
        return row;
    }

    private static long ownerInput() {
        return ownerJdbc().sql(insert("ledger_inputs", inputRow("test:" + UUID.randomUUID())) + " RETURNING id")
                .query(Long.class).single();
    }

    /** A record ID of this test's own, so the dedupe index never meets another test's rows. */
    private static String recordId() {
        return "TEST-" + UUID.randomUUID();
    }
}
