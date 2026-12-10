// Fuzzes tmake's view compiler, which turns a project's ERB templates and Otama (HTML + .otm logic
// file) templates into C++ source: ErbParser::parse() and OtamaConverter::convertToErb() (which
// runs THtmlParser and OtmParser). The tools/tmake sources are compiled into this harness by
// mayhem/build.sh. Input: first byte selects the trim mode; the rest is split at the first NUL
// into the HTML template and the .otm logic; the HTML part alone is also parsed as ERB.
#include "fuzz_common.h"
#include <TfException>
#include "erbparser.h"
#include "otamaconverter.h"

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return -1;
    }
    int trim = data[0] % 3;
    QByteArray in(reinterpret_cast<const char *>(data + 1), (qsizetype)(size - 1));
    qsizetype z = in.indexOf('\0');
    QString html = QString::fromUtf8(z < 0 ? in : in.left(z));
    QString otm = z < 0 ? QString() : QString::fromUtf8(in.mid(z + 1));
    try {
        ErbParser erb((ErbParser::TrimMode)trim);
        erb.parse(html);
        (void)erb.sourceCode();
        (void)erb.includeCode();
        (void)OtamaConverter::convertToErb(html, otm, trim);
    } catch (TfException &) {
    }
    return 0;
}
