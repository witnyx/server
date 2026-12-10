package com.witnyx.cloud.alert;

/**
 * What one alert run did for one tenant (rulings 10 and 11).
 *
 * @param messages the emails tried, one per recipient at most
 * @param accepted those the SMTP server took
 * @param refused  those it refused for good
 * @param failed   those that failed for now and are tried again in a later run
 * @param waiting  the findings that qualified but did not fit in their recipient's email; they go in a later run
 */
public record DispatchResult(int messages, int accepted, int refused, int failed, int waiting) {

    /** Nothing done: alerts are off. */
    public static final DispatchResult NONE = new DispatchResult(0, 0, 0, 0, 0);
}
