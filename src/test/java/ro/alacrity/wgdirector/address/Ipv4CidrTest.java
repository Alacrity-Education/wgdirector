package ro.alacrity.wgdirector.address;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Ipv4CidrTest {

    @Test
    void parsesSingleAddressAsSlash32() {
        Ipv4Cidr c = Ipv4Cidr.parse("10.1.2.3");
        assertThat(c.prefix()).isEqualTo(32);
        assertThat(c).hasToString("10.1.2.3/32");
    }

    @Test
    void parsesNetwork() {
        Ipv4Cidr c = Ipv4Cidr.parse("192.168.0.0/16");
        assertThat(c.prefix()).isEqualTo(16);
        assertThat(c.hasHostBits()).isFalse();
        assertThat(c).hasToString("192.168.0.0/16");
        assertThat(Ipv4Cidr.parse("0.0.0.0/0").prefix()).isZero();
        assertThat(Ipv4Cidr.parse("255.255.255.255").addressValue()).isEqualTo(0xFFFFFFFFL);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "10.1.2", "10.1.2.3.4", "010.1.1.1", "10.01.1.1", "10.1.1.256", "10.1.1.-1",
            "10.1.1.1/33", "10.1.1.1/-1", "10.1.1.1/", "10.1.1.1/08", "10.1.1.1/abc", " 10.1.1.1", "10.1.1.1 ",
            "10.1.1.1/24 ", "10.1.1.1//24", "10.1.1.1/2/4", "a.b.c.d", "10..1.1", "10.1.1.1.", "1000.1.1.1",
            "localhost", "+1.2.3.4", "1.2.3.4/+8", "١.2.3.4", "10.1.1.1\n"})
    void rejectsMalformed(String s) {
        assertThatThrownBy(() -> Ipv4Cidr.parse(s)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> Ipv4Cidr.parse(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsIpv6WithClearMessage() {
        assertThatThrownBy(() -> Ipv4Cidr.parse("fe80::1")).hasMessageContaining("IPv4");
        assertThatThrownBy(() -> Ipv4Cidr.parse("::1/128")).hasMessageContaining("IPv4");
    }

    @Test
    void hostBitsAndNetwork() {
        Ipv4Cidr c = Ipv4Cidr.parse("10.1.2.3/24");
        assertThat(c.hasHostBits()).isTrue();
        assertThat(c.network()).hasToString("10.1.2.0/24");
        assertThat(Ipv4Cidr.parse("10.1.2.3/32").hasHostBits()).isFalse();
        assertThat(Ipv4Cidr.parse("1.2.3.4/0").network()).hasToString("0.0.0.0/0");
    }

    @Test
    void containsAndOverlaps() {
        Ipv4Cidr a = Ipv4Cidr.parse("10.0.0.0/8");
        Ipv4Cidr b = Ipv4Cidr.parse("10.1.0.0/16");
        Ipv4Cidr c = Ipv4Cidr.parse("11.0.0.0/8");
        assertThat(a.contains(b)).isTrue();
        assertThat(b.contains(a)).isFalse();
        assertThat(a.contains(a)).isTrue();
        assertThat(a.overlaps(b)).isTrue();
        assertThat(b.overlaps(a)).isTrue();
        assertThat(a.overlaps(c)).isFalse();
        assertThat(Ipv4Cidr.parse("0.0.0.0/0").contains(c)).isTrue();
        assertThat(a.containsAddress(Ipv4Cidr.parse("10.255.255.255").addressValue())).isTrue();
        assertThat(a.containsAddress(Ipv4Cidr.parse("11.0.0.0").addressValue())).isFalse();
    }

    @Test
    void hosts() {
        Ipv4Cidr c = Ipv4Cidr.parse("10.20.30.0/24");
        assertThat(c.firstHost()).isEqualTo("10.20.30.1");
        assertThat(c.secondHost()).isEqualTo("10.20.30.2");
        assertThat(c.first()).isEqualTo(Ipv4Cidr.parse("10.20.30.0").addressValue());
        assertThat(c.last()).isEqualTo(Ipv4Cidr.parse("10.20.30.255").addressValue());
    }

    @Test
    void equalsAndHash() {
        assertThat(Ipv4Cidr.parse("10.0.0.1")).isEqualTo(Ipv4Cidr.parse("10.0.0.1/32"))
                .hasSameHashCodeAs(Ipv4Cidr.parse("10.0.0.1/32"));
        assertThat(Ipv4Cidr.parse("10.0.0.0/8")).isNotEqualTo(Ipv4Cidr.parse("10.0.0.0/9"));
    }
}
