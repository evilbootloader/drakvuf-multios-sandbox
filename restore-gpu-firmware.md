# Write the display card's firmware back with an external programmer

> **Status: NOT EXECUTED.** Written 2026-12-28, parked at the repository root
> until its EVIDENCE blocks are filled, then filed as `docs/runbooks/NN-…`.
> **Every command below is Candidate.** The image was made and checked on Dom0
> (`docs/runbooks/19-gpu-passthrough.md` §2 and §7); nothing has been read or
> written with a programmer yet, and the chip on this card has not been looked at.

For the GeForce GTX 970 of Dom0, after `sandboxd` or `scripts/gpu-firmware.py`
said `CHANGED`. A Raspberry Pi with a clip on the card's flash chip writes the
kept image back, with the card out of the PC.

**Why not from Dom0.** The rewritten card would take part in its own repair: it
can refuse the write or show a result that is not in the flash. Out of the PC
only the chip answers.

**First run: steps 1 to 6 only, while the card is healthy.** They write nothing.
They show that the clip works on this card and that the image is right, order
included, which are the two things this document assumes.

**What this does not repair.** If Dom0 has *booted* with the rewritten card,
the card's code ran before Xen. Treat Dom0 as compromised and install it again;
a clean card does not undo that.

---

## 1. What it needs

- A Raspberry Pi with the 40-pin header; the 4B is fine. Its pins are 3.3 V.
- A SOIC-8 test clip: Pomona 5250.
- Six female-female jumper wires, 10 cm.
- A multimeter. A phone camera or a magnifier for the chip's marking.
- A 1 kΩ resistor, only for a chip that refuses to be written (§7).
- Perhaps thermal paste: the chip can be under the cooler.

**Not a CH341A programmer** as it is sold: many put 5 V on the data lines of a
3.3 V chip ([libreboot](https://libreboot.org/docs/install/spi.html),
[thingino](https://blog.thingino.com/ch341a-programmer-voltage-bug-fix)).

The image, 262144 bytes, the whole chip in the chip's own order:

```
87f49c38285732540c91382c894e95ab41a26b73a88e6e9df137067c464f63a8  gpu-flash-2026-12-28-chip-order.bin
```

**Keep it, and that line, somewhere that is not Dom0.** A BIOS file from the web
or from `nvflash` is not a substitute: it lacks the header the chip starts with
and is smaller than the chip. Someone with a GTX 970 and only such a file
[did not get it back](https://www.computerbase.de/forum/threads/gtx970-mit-zerflashtem-bios-rettbar.1765960/page-3).
From a copy in `state/`:

```bash
python3 scripts/gpu-firmware.py chip-order state/0000-01-00.0.flash gpu-flash-chip-order.bin
```

On the Pi, once:

```bash
sudo raspi-config nonint do_spi 0     # SPI on
sudo apt install flashrom
ls /dev/spidev0.0                     # not there: reboot the Pi
sha256sum gpu-flash-2026-12-28-chip-order.bin
```

```
EVIDENCE 1


```

---

## 2. Take the card out

Shut Dom0 down. Switch the power supply off, pull the mains plug, press the
power button once to empty it. Touch bare metal of the case. Take off the
card's power cables and its screw, open the slot's latch, pull the card.

After an alarm: do not start the PC again with the card in it "to look".

---

## 3. Find the chip and read its marking

A black chip with **eight legs, four on each side**, about 5 x 4 mm, on either
side of the board. On cards of this model it is one of these, all 256 KiB and
all known to flashrom:

| Marking | Maker | Supply |
|---|---|---|
| `25LD020` | PMC / Chingis | 3.3 V |
| `25Q20B`, `25Q20C` | GigaDevice | 3.3 V |
| `25X20CL` | Winbond | 3.3 V |
| `25L2005`, `25L2006E` | Macronix | 3.3 V |

Look up the datasheet of the exact marking all the same. **Stop if it says
1.8 V** (`25Q20EW`, `25LQ20`, `25U20…`): the Pi's 3.3 V can destroy it.

**Two such chips?** Some cards have a second BIOS in a chip of its own, chosen by
a switch or by the output the monitor is on
([Gigabyte's GTX 970 G1](https://zanevaniperen.com/kb/0019-gtx970-bios-fix)).
**The two can differ, so the image must not be written to both.** It is of one of
them, the one in use on 2026-12-28. Read both (§5), and give the files names that
say which chip they are of. The one that is `SAME` in §6 is the image's chip, and
the only one it may be written to. Keep the other's file as its own backup. A
small switch on the card, or "Dual BIOS" on its box, says the same before the
cooler is off.

Take a photo, with the dot that marks pin 1.

```
EVIDENCE 3   marking, voltage, one chip or two


```

---

## 4. Wire it, with the Pi switched off

With the multimeter, on the chip: resistance between leg 8 (supply) and leg 4
(ground). **Below about 1 kΩ, do not use the clip**: the Pi would have to feed
the rest of the card as well. Go to §8.

| Leg of the chip | | Pin of the Pi's header |
|---|---|---|
| 1, at the dot | CS | 24 |
| 2 | data out | 21 |
| 3 | WP | not connected |
| 4 | ground | 25 |
| 5 | data in | 19 |
| 6 | clock | 23 |
| 7 | HOLD | not connected |
| 8 | 3.3 V | 17 |

The legs count anticlockwise from the dot, seen from above. **17 is 3.3 V; 2 and
4 on that header are 5 V.** WP and HOLD are normally held up by the board.

Put the clip on the chip first, then the wires on the Pi, check the table once
more, then switch the Pi on. If it does not start or restarts, switch it off at
once: the card draws too much. §8.

---

## 5. Read the chip, twice

```bash
P=linux_spi:dev=/dev/spidev0.0,spispeed=1000
sudo flashrom -p $P                   # must name ONE chip of 256 kB
sudo flashrom -p $P -r read1.bin
sudo flashrom -p $P -r read2.bin
sha256sum read1.bin read2.bin
```

- *Several names for the chip*: add `-c "<the one that fits the marking>"` to
  every command.
- *No chip, or the two files differ*: the clip. Pi off, clean the legs, put it
  on again. Several tries are normal. Then `spispeed=500`.
- *Only `00` or `FF` in the file* (`xxd read1.bin | head`): no contact, or the
  card holds the lines. It is not what the chip contains. Do not write.

**Do not go on until both files are the same and are not empty.**

```
EVIDENCE 5


```

---

## 6. Compare

```bash
cmp read1.bin gpu-flash-2026-12-28-chip-order.bin && echo SAME
```

- **`SAME`: there is nothing to write back.** Go to §9. On the first run this is
  the result to expect, and it proves the image and its order.
- **Different, on the first run, with a healthy card: stop.** Then the image or
  its order is wrong, and writing it would break the card. Keep `read1.bin`: it is
  the better backup.
- **Different, after an alarm: that is what the sample wrote.** Keep `read1.bin`
  with the job's number, away from Dom0.

```
EVIDENCE 6


```

---

## 7. Write it back

Only after an alarm, and only if §6 said `SAME` on an earlier, healthy day. Do
not touch the clip meanwhile.

```bash
sudo flashrom -p $P -w gpu-flash-2026-12-28-chip-order.bin     # has to end in VERIFIED
sudo flashrom -p $P -r after.bin
cmp after.bin gpu-flash-2026-12-28-chip-order.bin && echo SAME
```

- *It fails or does not verify*: **leave everything connected** and run it again.
  The chip can be written as often as needed as long as it answers.
- *`Block protection could not be disabled!` or `Unsetting lock bit(s) failed.`*:
  the chip is write-protected and WP, leg 3, holds the protection. Without that,
  flashrom lifts a protection by itself before it writes. Pi off, leg 3 through
  **1 kΩ** to the Pi's pin 1 (3.3 V), Pi on, and measure from leg 3 to leg 4:
  - *2.5 V or more*: write again.
  - *less*: the board holds leg 3 down. Not a smaller resistor: §8.

  `--wp-status` does not help here. flashrom 1.3 (Debian 12) has it for none of
  the chips in §3, and 1.4 (Debian 13) only for the `25X20`. For the others it
  says `WP operations are not implemented for this chip`, which is not a fault of
  the chip.

```
EVIDENCE 7


```

---

## 8. When the clip does not work

The board loads the lines, or something is in the clip's way. Then the chip has
to come off the board (hot air), into a SOIC-8 socket or adapter on the same
wires, with 10 kΩ from legs 3 and 7 to leg 8 and 100 nF between legs 8 and 4. A
new chip of the same type, written first and soldered in place of the old one,
is as good and leaves the old one as evidence. A repair shop for graphics cards
does this every day: give them the image.

Another card of the same model is the other way out. The template knows the
card by its slot and model; its own firmware is then a new copy (runbook 19 §2).

---

## 9. Put it back

Pi off, clip off, card in, power cables, monitor on the output it was on. Start
Dom0, and before `sandboxd`:

```bash
cd /root/drakvuf-multios-sandbox
python3 scripts/gpu-firmware.py check 01:00.0
```

Then one harmless analysis with the card.

```
EVIDENCE 9


```

---

## When to do this

| | |
|---|---|
| Once, soon | §1 to §6, to prove the image and the clip |
| `CHANGED` | all of it, and do not start the PC with the card in it before |
| Dom0 crashed, hung or lost power **during** an analysis with the card, or the card did not come back from one | §2 to §6 before the next start. It was not compared |
| Before an ordinary reboot | not this: `scripts/gpu-firmware.py check` |

Opening the PC and clipping the chip wears both. Done at every reboot, it would
sooner break the card than find something.

Sources: flashrom on the [Raspberry Pi](https://flashrom.org/user_docs/raspberry_pi.html)
(the pins) and [in a circuit](https://flashrom.org/user_docs/in_system.html); chips
seen on GTX 970 boards: [ASUS](https://schemcad.com/s/board/laptops/ASUS/ASUS_GTX970_4GD5_REV1.01_60PA06W0-VG0A31.fz),
[ASUS Strix](https://schemcad.com/s/board/laptops/ASUS/ASUS_GEFORCE_GTX970_STRIX_OC_C2004PM_REV._1.00_60YV07F0-VG0A05.fz),
Gigabyte and the forum thread above; the 1 kΩ limit is
[a rule of thumb](https://forums.tomshardware.com/threads/recovering-a-motherboard-graphics-card-from-a-bad-bios-flash-with-ch341-flasher-1-8v-adapter-and-a-soic-8-clip.3593910).
