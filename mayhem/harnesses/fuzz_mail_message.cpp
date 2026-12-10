// Fuzzes the internet-message (RFC 5322 / MIME) header parsers: TMailMessage (headers, address
// lists, MIME-encoded subject), THttpUtility::fromMimeEncoded, THttpResponseHeader (status line +
// headers, as read from an upstream HTTP server) and TContentHeader.
#include "fuzz_common.h"
#include <TMailMessage>
#include <THttpUtility>
#include <THttpResponseHeader>
#include <TContentHeader>
#include <TfException>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    try {
        TMailMessage m(QString::fromUtf8(in));
        (void)m.subject();
        (void)m.from();
        (void)m.fromAddress();
        (void)m.to();
        (void)m.cc();
        (void)m.bcc();
        (void)m.body();
        (void)m.recipients();
        (void)m.toByteArray();

        (void)THttpUtility::fromMimeEncoded(in);

        THttpResponseHeader rh(in);
        (void)rh.statusCode();
        (void)rh.toByteArray();

        TContentHeader ch(in);
        (void)ch.contentType();
        (void)ch.toByteArray();
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
