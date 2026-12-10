package com.witnyx.cloud.anchor;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConfiguredTimestampClientTest {

    private static final TimestampClient CLIENT = new TimestampClient() {
        @Override
        public String name() {
            return "tsa";
        }

        @Override
        public boolean qualified() {
            return false;
        }

        @Override
        public TimestampResult timestamp(byte[] sha256Digest) throws TimestampException {
            throw new TimestampException(TimestampException.Kind.NETWORK, "not used");
        }
    };

    @Test
    void copiesTheBundleInAndOut() {
        byte[] bundle = {1, 2, 3};
        ConfiguredTimestampClient configured = new ConfiguredTimestampClient(CLIENT, bundle);

        bundle[0] = 9;
        configured.trustPem()[1] = 9;

        assertThat(configured.trustPem()).isEqualTo(new byte[] {1, 2, 3});
        assertThat(configured.client()).isSameAs(CLIENT);
    }

    @Test
    void allowsNoBundleButNeedsAClient() {
        assertThat(new ConfiguredTimestampClient(CLIENT, null).trustPem()).isNull();
        assertThatThrownBy(() -> new ConfiguredTimestampClient(null, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessage("client");
    }
}
