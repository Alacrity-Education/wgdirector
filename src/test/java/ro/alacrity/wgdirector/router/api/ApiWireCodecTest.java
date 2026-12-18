package ro.alacrity.wgdirector.router.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ApiWireCodecTest {

    @ParameterizedTest
    @CsvSource({"0,1", "127,1", "128,2", "16383,2", "16384,3", "2097151,3", "2097152,4", "268435455,4",
            "268435456,5", "4294967295,5"})
    void lengthRoundTrips(long len, int bytes) throws Exception {
        byte[] enc = ApiWireCodec.encodeLength(len);
        assertThat(enc).hasSize(bytes);
        assertThat(ApiWireCodec.readLength(new ByteArrayInputStream(enc))).isEqualTo(len);
    }

    @Test
    void knownEncodings() {
        assertThat(ApiWireCodec.encodeLength(0x80)).containsExactly(0x80, 0x80);
        assertThat(ApiWireCodec.encodeLength(0x4000)).containsExactly(0xC0, 0x40, 0x00);
        assertThat(ApiWireCodec.encodeLength(0x200000)).containsExactly(0xE0, 0x20, 0x00, 0x00);
        assertThat(ApiWireCodec.encodeLength(0x10000000)).containsExactly(0xF0, 0x10, 0x00, 0x00, 0x00);
    }

    @Test
    void sentenceRoundTripUtf8() throws Exception {
        List<String> words = List.of("/interface/print", "=comment=ăîșț €", "=x=" + "a".repeat(300));
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ApiWireCodec.writeSentence(bos, words);
        assertThat(ApiWireCodec.readSentence(new ByteArrayInputStream(bos.toByteArray()))).isEqualTo(words);
    }
}
