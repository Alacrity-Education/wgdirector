package ro.alacrity.wgdirector.router.api;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Wire format of the RouterOS API: a sentence is a sequence of words, each prefixed with a
 * variable-length (1-5 byte) length; an empty word (length 0) ends the sentence. Words are UTF-8.
 */
public final class ApiWireCodec {

    /** Safety limit for a single received word (1 MiB). */
    static final int MAX_WORD = 1024 * 1024;
    /** Safety limit for the number of words in one received sentence. */
    static final int MAX_WORDS = 1000;
    /** Safety limit for everything received in answer to one command (32 MiB). */
    static final long MAX_REPLY = 32L * 1024 * 1024;

    /** A received reply exceeded a size limit; the connection must be dropped. */
    static final class ReplyLimitException extends IOException {
        ReplyLimitException(String message) {
            super(message);
        }
    }

    private ApiWireCodec() {
    }

    /** Encode a word length using the MikroTik variable-length scheme. */
    public static byte[] encodeLength(long len) {
        if (len < 0 || len > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("invalid length " + len);
        }
        if (len < 0x80) {
            return new byte[] {(byte) len};
        }
        if (len < 0x4000) {
            long v = len | 0x8000;
            return new byte[] {(byte) (v >> 8), (byte) v};
        }
        if (len < 0x200000) {
            long v = len | 0xC00000;
            return new byte[] {(byte) (v >> 16), (byte) (v >> 8), (byte) v};
        }
        if (len < 0x10000000) {
            long v = len | 0xE0000000L;
            return new byte[] {(byte) (v >> 24), (byte) (v >> 16), (byte) (v >> 8), (byte) v};
        }
        return new byte[] {(byte) 0xF0, (byte) (len >> 24), (byte) (len >> 16), (byte) (len >> 8), (byte) len};
    }

    /** Decode a word length from the stream. */
    public static long readLength(InputStream in) throws IOException {
        int b = readByte(in);
        if (b < 0x80) {
            return b;
        }
        if (b < 0xC0) {
            return ((long) (b & 0x3F) << 8) | readByte(in);
        }
        if (b < 0xE0) {
            long v = (long) (b & 0x1F) << 16;
            v |= (long) readByte(in) << 8;
            return v | readByte(in);
        }
        if (b < 0xF0) {
            long v = (long) (b & 0x0F) << 24;
            v |= (long) readByte(in) << 16;
            v |= (long) readByte(in) << 8;
            return v | readByte(in);
        }
        if (b == 0xF0) {
            long v = (long) readByte(in) << 24;
            v |= (long) readByte(in) << 16;
            v |= (long) readByte(in) << 8;
            return v | readByte(in);
        }
        throw new IOException("invalid length prefix 0x" + Integer.toHexString(b));
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new EOFException("connection closed by router");
        }
        return b;
    }

    /** Write a sentence (words followed by the empty terminator word) and flush. */
    public static void writeSentence(OutputStream out, List<String> words) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        for (String w : words) {
            byte[] data = w.getBytes(StandardCharsets.UTF_8);
            buf.write(encodeLength(data.length));
            buf.write(data);
        }
        buf.write(0);
        out.write(buf.toByteArray());
        out.flush();
    }

    /** Read one sentence (all words up to the empty terminator). */
    public static List<String> readSentence(InputStream in) throws IOException {
        return readSentence(in, new long[] {MAX_REPLY});
    }

    /**
     * Read one sentence, enforcing the word size / word count limits and deducting the received bytes
     * from {@code remaining[0]} (the total budget for the reply to one command).
     *
     * @throws ReplyLimitException when a limit is exceeded
     */
    static List<String> readSentence(InputStream in, long[] remaining) throws IOException {
        List<String> words = new ArrayList<>();
        while (true) {
            long len = readLength(in);
            if (len == 0) {
                return words;
            }
            if (len > MAX_WORD) {
                throw new ReplyLimitException("word too large: " + len);
            }
            if (words.size() >= MAX_WORDS) {
                throw new ReplyLimitException("too many words in one sentence");
            }
            remaining[0] -= len;
            if (remaining[0] < 0) {
                throw new ReplyLimitException("reply too large");
            }
            byte[] data = in.readNBytes((int) len);
            if (data.length != len) {
                throw new EOFException("connection closed mid-word");
            }
            words.add(new String(data, StandardCharsets.UTF_8));
        }
    }
}
