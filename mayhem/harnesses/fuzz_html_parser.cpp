// Fuzzes the HTML parser (THtmlParser) that the Otama view system runs on templates. The input is
// split at the first NUL byte: the first part is parsed and printed back, and when a second part
// exists it is parsed too and merged into / appended to the first tree.
#include "fuzz_common.h"
#include <THtmlParser>
#include <TfException>

TF_FUZZ_INITIALIZE

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QByteArray in(reinterpret_cast<const char *>(data), (qsizetype)size);
    qsizetype z = in.indexOf('\0');
    try {
        THtmlParser p;
        p.parse(QString::fromUtf8(z < 0 ? in : in.left(z)));
        (void)p.toString();
        (void)p.elementCount();
        if (z >= 0) {
            QString second = QString::fromUtf8(in.mid(z + 1));
            THtmlParser q;
            q.parse(second);
            THtmlParser r = p;
            r.merge(q);
            (void)r.toString();
            if (p.elementCount() > 0) {
                p.append(0, q);
                (void)p.toString();
            }
        }
    } catch (TfException &) {
        // ClientErrorException / RuntimeException etc.: the framework's documented rejection
    }
    return 0;
}
