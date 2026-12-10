package com.witnyx.cloud.radar;

import java.util.List;

/**
 * One approved "not affected" decision in a stored CLI report (plan C3, ruling 7).
 *
 * @param index the position of the finding in the report's {@code findings} array
 * @param ids   the finding's {@code id} and the aliases in its {@code details.aliases}, without repeats, sorted
 * @param purl  the finding's {@code component.purl} as the report wrote it
 */
public record NotAffected(int index, List<String> ids, String purl) {

    public NotAffected {
        ids = List.copyOf(ids);
    }
}
