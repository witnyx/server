package com.witnyx.cloud.demo;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;

import java.util.List;

/**
 * The seeder's log from before the demo's start, for the classes that see the start itself ({@link DemoStartTest}
 * and {@link DemoSeedTest}). They declare the same context, {@code witnyx.test.demo-context=start} and
 * {@link Attach}, so it starts once, on a database of its own. The log stays attached while other demo contexts
 * start, in whatever order the classes run, so it holds their starts too: {@link #startOf} picks one start's lines.
 */
final class SeederLog {

    /** How the last line of every start begins: the code line, whose code is new at each start. */
    private static final String CODE_LINE = "demo: sign in with code ";

    private static final ListAppender<ILoggingEvent> EVENTS = new ListAppender<>();

    static {
        attach();
    }

    private SeederLog() {
    }

    /**
     * Attaches the log again once Spring Boot has set up logging, before any bean is made. When this context is the
     * first of the run, or the first after a cached one was closed, Boot's set-up resets Logback, which detaches and
     * stops every appender, the one the static block attached included.
     */
    static final class Attach implements ApplicationContextInitializer<ConfigurableApplicationContext> {

        @Override
        public void initialize(ConfigurableApplicationContext context) {
            attach();
        }
    }

    /**
     * The lines of the start whose code is {@code code}: the lines after the previous start's code line, up to and
     * with this start's own. Starts run one after the other on the test's thread, so each start's lines are together.
     *
     * @throws AssertionError when no start logged that code
     */
    static List<ILoggingEvent> startOf(String code) {
        List<ILoggingEvent> events = List.copyOf(EVENTS.list);
        int end = -1;
        for (int i = 0; i < events.size() && end < 0; i++) {
            if (events.get(i).getFormattedMessage().equals(CODE_LINE + code)) {
                end = i;
            }
        }
        if (end < 0) {
            throw new AssertionError("no start logged this context's code line");
        }
        int start = end;
        while (start > 0 && !events.get(start - 1).getFormattedMessage().startsWith(CODE_LINE)) {
            start--;
        }
        return events.subList(start, end + 1);
    }

    /**
     * Runs {@code work} with the seeder's events going to {@code other} instead of here, so that what it logs is not
     * taken for the start's.
     */
    static void divert(ListAppender<ILoggingEvent> other, Runnable work) {
        Logger seeder = seeder();
        other.start();
        seeder.detachAppender(EVENTS);
        seeder.addAppender(other);
        try {
            work.run();
        } finally {
            seeder.detachAppender(other);
            seeder.addAppender(EVENTS);
        }
    }

    private static void attach() {
        Logger seeder = seeder();
        if (!EVENTS.isStarted()) {
            EVENTS.start();
        }
        if (!seeder.isAttached(EVENTS)) {
            seeder.addAppender(EVENTS);
        }
    }

    private static Logger seeder() {
        return (Logger) LoggerFactory.getLogger(DemoSeeder.class);
    }
}
