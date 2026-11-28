#include <fcntl.h>
#include <io.h>
#include <stdlib.h>

/* Binary stdout preserves DTBs when the embedded tool uses -o -. */
#undef main
int ait_tool_main(int argc, char **argv);

int main(int argc, char **argv)
{
    _set_fmode(_O_BINARY);
    _setmode(0, _O_BINARY);
    _setmode(1, _O_BINARY);
    return ait_tool_main(argc, argv);
}
