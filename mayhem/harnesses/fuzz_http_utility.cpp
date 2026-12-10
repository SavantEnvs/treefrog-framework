// Fuzzes THttpUtility's decoders and escapers (percent-decoding, form splitting, HTTP date
// parsing, HTML/JSON escaping) and the Cookie header parser TCookie::parseCookies.
#include "fuzz_common.h"
#include <THttpUtility>
#include <TCookie>
#include <TfException>
#include <cstdlib>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    try {
        QString dec = THttpUtility::fromUrlEncoding(in);
        (void)THttpUtility::toUrlEncoding(dec);
        (void)THttpUtility::fromFormUrlEncoded(in);
        (void)THttpUtility::fromHttpDateTimeString(in);
        (void)THttpUtility::fromHttpDateTimeUTCString(in);
        (void)THttpUtility::htmlEscape(in);
        (void)THttpUtility::jsonEscape(in);
        (void)THttpUtility::trimmedQuotes(QString::fromUtf8(in));
        QString s = QString::fromUtf8(in);
        // Percent-encoding then decoding a string must give it back.
        if (THttpUtility::fromUrlEncoding(THttpUtility::toUrlEncoding(s)) != s) {
            abort();
        }
        for (const auto &c : TCookie::parseCookies(in)) {
            (void)c.name();
            (void)c.value();
            (void)c.toRawForm();
        }
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
