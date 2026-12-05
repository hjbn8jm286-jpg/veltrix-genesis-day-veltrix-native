#![no_std]
#![no_main]

//! Runs the Mercatus engine inside the guest. Ops 17..=19 stay the meter.
//! Bot registration uses opcodes 20..=31's engine. live_market stays off.

use core::mem::MaybeUninit;
use libveltrix::*;
use veltrix_vtx::{BotExecEnv, MercatusEngine, VtxError, BOT_CAP_REASONING, VTX_LIVE_MARKET_ENABLED};

static mut MERC: MaybeUninit<MercatusEngine> = MaybeUninit::uninit();

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    if VTX_LIVE_MARKET_ENABLED {
        print("[mercatus] LIVE_MARKET\n");
        exit(1);
    }
    let merc = unsafe {
        MERC.write(MercatusEngine::new([0x7A; 32]));
        MERC.assume_init_mut()
    };
    if merc.seed_default_rate_cards().is_err() {
        print("[mercatus] RATE_FAIL\n");
        exit(2);
    }
    let denied = merc.register_bot(
        b"fake_prompt_bot",
        b"vendor_a",
        3,
        b"0.1",
        BOT_CAP_REASONING,
        b"gpt-oss-20b",
        BotExecEnv::PromptOnly,
        b"none",
        b"none",
        0x01,
        10,
        16,
        1,
        true,
        [0x11; 32],
    );
    if denied != Err(VtxError::PromptOnlyBot) {
        print("[mercatus] PROMPT_NOT_DENIED\n");
        exit(3);
    }
    if merc
        .register_bot(
            b"bot_linux",
            b"vendor_a",
            3,
            b"1.0.0",
            BOT_CAP_REASONING,
            b"gpt-oss-20b",
            BotExecEnv::LocalSubprocessSandbox,
            b"native_tool",
            b"vlens_plugin",
            0x01,
            10,
            16,
            1,
            true,
            [0x22; 32],
        )
        .is_err()
    {
        print("[mercatus] REGISTER_FAIL\n");
        exit(4);
    }
    print("[mercatus] live_market=0 prompt_only=denied bot=registered\n");
    exit(0);
}
