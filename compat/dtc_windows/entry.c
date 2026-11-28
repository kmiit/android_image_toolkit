#include <fcntl.h>
#include <io.h>
#include <stdlib.h>

/* Binary stdout preserves DTBs when the embedded tool uses -o -. */
#undef main
int ait_tool_main(int argc, char **argv);

int main(int argc, char **argv)
{
    /* Use the default file mode exposed by older MinGW CRTs. */
    _fmode = _O_BINARY;
    _setmode(0, _O_BINARY);
    _setmode(1, _O_BINARY);
    return ait_tool_main(argc, argv);
}
