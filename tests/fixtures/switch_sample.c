/* A switch dense enough that -O2 builds a jump table for it. The corpus had no jump table
   anywhere, so switch recovery was only ever exercised by the synthetic image inside
   tests/switch_pseudo.rs. This is ordinary C, compiled by the system compiler, and the linked
   image is the fixture.

   Each arm does something different through a volatile store, because arms that only return
   a constant get folded into arithmetic and the table never appears. */

static volatile unsigned sink;

static void bucket(unsigned x) {
    switch (x) {
    case 0: sink = 0x101; break;
    case 1: sink = 0x202; break;
    case 2: sink = 0x303; break;
    case 3: sink = 0x404; break;
    case 4: sink = 0x505; break;
    case 5: sink = 0x606; break;
    case 6: sink = 0x707; break;
    case 7: sink = 0x808; break;
    case 8: sink = 0x909; break;
    case 9: sink = 0xa0a; break;
    case 10: sink = 0xb0b; break;
    case 11: sink = 0xc0c; break;
    case 12: sink = 0xd0d; break;
    case 13: sink = 0xe0e; break;
    case 14: sink = 0xf0f; break;
    case 15: sink = 0x111; break;
    default: sink = 0; break;
    }
}

int switch_entry(unsigned a) {
    bucket(a & 15u);
    return (int)sink;
}
