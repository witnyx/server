package com.witnyx.cloud.ingest;

import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Objects;

/**
 * The versioned package URLs in production across every tenant (rulings 6, 18 and 19), which the ledger asks OSV
 * about. It reads through the definer function {@code witnyx_production_purls}, so it needs no tenant scope,
 * and it learns no tenant, service or deploy.
 */
@Repository
public class ProductionComponents {

    private final JdbcClient jdbc;

    public ProductionComponents(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * The distinct package URLs of the latest {@code deploy} event of every service in each of the environments,
     * in byte order. The latest is the one with the highest seq on its tenant's chain, the order of arrival, which
     * a clock step cannot change. Release events never count.
     */
    public List<String> purls(List<String> environments) {
        String[] names = environments.stream().map(name -> Objects.requireNonNull(name, "environment"))
                .toArray(String[]::new);
        SqlTypeValue array = (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf("text", names));
        return jdbc.sql("SELECT purl FROM witnyx_production_purls(?)").param(array).query(String.class).list();
    }
}
