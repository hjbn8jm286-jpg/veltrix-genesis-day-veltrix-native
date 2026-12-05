#![allow(dead_code)]

//! Native `#![no_std]` Pinyin Input Method Engine (IME) for Veltrix OS 0.3.0 Horizon.
//! Converts ASCII Pinyin keystrokes (`a..z`) into UTF-8 Simplified Chinese candidates
//! with prefix matching, candidate paging, and `Ctrl+Space` EN/中文 toggling.

pub const IME_MAX_COMPOSITION: usize = 24;
pub const IME_PAGE_SIZE: usize = 6;

#[derive(Clone, Copy)]
pub struct PinyinEntry {
    pub py: &'static str,
    pub cands: &'static str,
}

/// Core Mandarin syllable & OS-domain phrase lexicon (UTF-8 candidates).
static PINYIN_LEXICON: &[PinyinEntry] = &[
    PinyinEntry { py: "a", cands: "啊阿呵" },
    PinyinEntry { py: "ai", cands: "爱艾哀矮" },
    PinyinEntry { py: "an", cands: "安按案暗" },
    PinyinEntry { py: "anzhuang", cands: "安装" },
    PinyinEntry { py: "ao", cands: "奥傲熬" },
    PinyinEntry { py: "ba", cands: "把八吧巴爸" },
    PinyinEntry { py: "bai", cands: "白百败摆" },
    PinyinEntry { py: "ban", cands: "版半办班般" },
    PinyinEntry { py: "bang", cands: "帮棒榜" },
    PinyinEntry { py: "bao", cands: "包报保宝" },
    PinyinEntry { py: "baocun", cands: "保存" },
    PinyinEntry { py: "bei", cands: "被北备背悲" },
    PinyinEntry { py: "ben", cands: "本奔笨" },
    PinyinEntry { py: "bi", cands: "比必笔币闭" },
    PinyinEntry { py: "bian", cands: "变边编便" },
    PinyinEntry { py: "biao", cands: "表标" },
    PinyinEntry { py: "bie", cands: "别" },
    PinyinEntry { py: "bing", cands: "并病兵" },
    PinyinEntry { py: "bo", cands: "播波博" },
    PinyinEntry { py: "bu", cands: "不步部布补" },
    PinyinEntry { py: "cai", cands: "才采菜" },
    PinyinEntry { py: "can", cands: "参" },
    PinyinEntry { py: "cao", cands: "草操" },
    PinyinEntry { py: "ce", cands: "测策" },
    PinyinEntry { py: "ceshi", cands: "测试" },
    PinyinEntry { py: "cha", cands: "查差茶" },
    PinyinEntry { py: "chan", cands: "产" },
    PinyinEntry { py: "chang", cands: "长常场唱" },
    PinyinEntry { py: "chao", cands: "超朝" },
    PinyinEntry { py: "che", cands: "车彻" },
    PinyinEntry { py: "chen", cands: "陈沉晨" },
    PinyinEntry { py: "cheng", cands: "成程城称" },
    PinyinEntry { py: "chenggong", cands: "成功" },
    PinyinEntry { py: "chi", cands: "持吃迟池" },
    PinyinEntry { py: "chong", cands: "重充冲" },
    PinyinEntry { py: "chu", cands: "出初处除" },
    PinyinEntry { py: "chuan", cands: "传穿" },
    PinyinEntry { py: "chuang", cands: "窗创" },
    PinyinEntry { py: "chuangkou", cands: "窗口" },
    PinyinEntry { py: "ci", cands: "次此词" },
    PinyinEntry { py: "cong", cands: "从" },
    PinyinEntry { py: "cu", cands: "粗" },
    PinyinEntry { py: "cun", cands: "存村" },
    PinyinEntry { py: "cuo", cands: "错" },
    PinyinEntry { py: "da", cands: "大打达" },
    PinyinEntry { py: "dai", cands: "代带待" },
    PinyinEntry { py: "dan", cands: "但单" },
    PinyinEntry { py: "dang", cands: "当党" },
    PinyinEntry { py: "dao", cands: "到道导倒" },
    PinyinEntry { py: "de", cands: "的得地" },
    PinyinEntry { py: "deng", cands: "等登灯" },
    PinyinEntry { py: "di", cands: "地第低底" },
    PinyinEntry { py: "dian", cands: "点电店" },
    PinyinEntry { py: "diao", cands: "调" },
    PinyinEntry { py: "ding", cands: "定顶订" },
    PinyinEntry { py: "dong", cands: "动东冬懂" },
    PinyinEntry { py: "dou", cands: "都读" },
    PinyinEntry { py: "du", cands: "度读独" },
    PinyinEntry { py: "duan", cands: "端短断" },
    PinyinEntry { py: "dui", cands: "对队" },
    PinyinEntry { py: "duo", cands: "多" },
    PinyinEntry { py: "e", cands: "额俄恶" },
    PinyinEntry { py: "er", cands: "而二儿" },
    PinyinEntry { py: "fa", cands: "发法" },
    PinyinEntry { py: "fan", cands: "反翻返饭" },
    PinyinEntry { py: "fang", cands: "方放防" },
    PinyinEntry { py: "fei", cands: "非飞费" },
    PinyinEntry { py: "fen", cands: "分份" },
    PinyinEntry { py: "feng", cands: "风封" },
    PinyinEntry { py: "fu", cands: "服复附福父" },
    PinyinEntry { py: "gai", cands: "改该" },
    PinyinEntry { py: "gan", cands: "感干敢" },
    PinyinEntry { py: "gang", cands: "刚港" },
    PinyinEntry { py: "gao", cands: "高告" },
    PinyinEntry { py: "ge", cands: "个各格歌" },
    PinyinEntry { py: "gei", cands: "给" },
    PinyinEntry { py: "gen", cands: "跟根" },
    PinyinEntry { py: "geng", cands: "更" },
    PinyinEntry { py: "gengxin", cands: "更新" },
    PinyinEntry { py: "gong", cands: "工公共功" },
    PinyinEntry { py: "gou", cands: "够构购" },
    PinyinEntry { py: "gu", cands: "故古固" },
    PinyinEntry { py: "guan", cands: "关管观" },
    PinyinEntry { py: "guang", cands: "光广" },
    PinyinEntry { py: "gui", cands: "规贵归" },
    PinyinEntry { py: "guo", cands: "国过果" },
    PinyinEntry { py: "hai", cands: "还海害" },
    PinyinEntry { py: "han", cands: "汉含寒" },
    PinyinEntry { py: "hang", cands: "行" },
    PinyinEntry { py: "hao", cands: "好号毫" },
    PinyinEntry { py: "he", cands: "和合核河" },
    PinyinEntry { py: "hei", cands: "黑" },
    PinyinEntry { py: "hen", cands: "很" },
    PinyinEntry { py: "heng", cands: "横" },
    PinyinEntry { py: "hong", cands: "红" },
    PinyinEntry { py: "hou", cands: "后候" },
    PinyinEntry { py: "hu", cands: "互护户呼" },
    PinyinEntry { py: "hua", cands: "话画化花" },
    PinyinEntry { py: "huai", cands: "坏" },
    PinyinEntry { py: "huan", cands: "还换环欢" },
    PinyinEntry { py: "huang", cands: "黄" },
    PinyinEntry { py: "hui", cands: "会回恢复" },
    PinyinEntry { py: "huiyi", cands: "会议" },
    PinyinEntry { py: "hun", cands: "混" },
    PinyinEntry { py: "huo", cands: "或活火获" },
    PinyinEntry { py: "ji", cands: "机及基集记级极" },
    PinyinEntry { py: "jia", cands: "家加价" },
    PinyinEntry { py: "jiami", cands: "加密" },
    PinyinEntry { py: "jian", cands: "件间见建简" },
    PinyinEntry { py: "jiang", cands: "将讲强" },
    PinyinEntry { py: "jiao", cands: "交教校" },
    PinyinEntry { py: "jie", cands: "接节界解结" },
    PinyinEntry { py: "jieshu", cands: "结束" },
    PinyinEntry { py: "jin", cands: "进今金近仅" },
    PinyinEntry { py: "jing", cands: "经京精静" },
    PinyinEntry { py: "jiu", cands: "就九久旧" },
    PinyinEntry { py: "ju", cands: "具局据句" },
    PinyinEntry { py: "jue", cands: "决绝觉" },
    PinyinEntry { py: "jun", cands: "均" },
    PinyinEntry { py: "kai", cands: "开" },
    PinyinEntry { py: "kan", cands: "看" },
    PinyinEntry { py: "kao", cands: "考" },
    PinyinEntry { py: "ke", cands: "可科克客" },
    PinyinEntry { py: "kong", cands: "空控" },
    PinyinEntry { py: "kou", cands: "口" },
    PinyinEntry { py: "ku", cands: "库苦" },
    PinyinEntry { py: "kuai", cands: "快块" },
    PinyinEntry { py: "kuan", cands: "宽" },
    PinyinEntry { py: "kuang", cands: "框况" },
    PinyinEntry { py: "lai", cands: "来" },
    PinyinEntry { py: "lan", cands: "蓝" },
    PinyinEntry { py: "lao", cands: "老" },
    PinyinEntry { py: "le", cands: "了乐" },
    PinyinEntry { py: "lei", cands: "类累" },
    PinyinEntry { py: "li", cands: "里理力立离例" },
    PinyinEntry { py: "lian", cands: "连联脸" },
    PinyinEntry { py: "lianbang", cands: "联邦" },
    PinyinEntry { py: "liang", cands: "两量亮" },
    PinyinEntry { py: "liao", cands: "聊了" },
    PinyinEntry { py: "lie", cands: "列" },
    PinyinEntry { py: "lin", cands: "林" },
    PinyinEntry { py: "ling", cands: "领令另" },
    PinyinEntry { py: "liu", cands: "流留六" },
    PinyinEntry { py: "long", cands: "龙" },
    PinyinEntry { py: "lou", cands: "楼" },
    PinyinEntry { py: "lu", cands: "路录" },
    PinyinEntry { py: "luo", cands: "落络" },
    PinyinEntry { py: "ma", cands: "吗马妈码" },
    PinyinEntry { py: "mai", cands: "买卖" },
    PinyinEntry { py: "man", cands: "满慢" },
    PinyinEntry { py: "mang", cands: "忙" },
    PinyinEntry { py: "mao", cands: "毛" },
    PinyinEntry { py: "me", cands: "么" },
    PinyinEntry { py: "mei", cands: "没每美" },
    PinyinEntry { py: "men", cands: "们门" },
    PinyinEntry { py: "mi", cands: "密米" },
    PinyinEntry { py: "mian", cands: "面免" },
    PinyinEntry { py: "miao", cands: "秒" },
    PinyinEntry { py: "ming", cands: "明名命" },
    PinyinEntry { py: "miwen", cands: "密文" },
    PinyinEntry { py: "mo", cands: "模末" },
    PinyinEntry { py: "mu", cands: "目" },
    PinyinEntry { py: "na", cands: "那拿哪" },
    PinyinEntry { py: "nan", cands: "南难男" },
    PinyinEntry { py: "nei", cands: "内" },
    PinyinEntry { py: "neng", cands: "能" },
    PinyinEntry { py: "ni", cands: "你拟泥" },
    PinyinEntry { py: "nian", cands: "年念" },
    PinyinEntry { py: "nin", cands: "您" },
    PinyinEntry { py: "nong", cands: "农" },
    PinyinEntry { py: "nu", cands: "努" },
    PinyinEntry { py: "nuan", cands: "暖" },
    PinyinEntry { py: "o", cands: "哦" },
    PinyinEntry { py: "ou", cands: "欧" },
    PinyinEntry { py: "pa", cands: "怕" },
    PinyinEntry { py: "pai", cands: "排" },
    PinyinEntry { py: "pan", cands: "盘判" },
    PinyinEntry { py: "pang", cands: "旁" },
    PinyinEntry { py: "pao", cands: "跑" },
    PinyinEntry { py: "pei", cands: "配" },
    PinyinEntry { py: "peng", cands: "朋" },
    PinyinEntry { py: "pi", cands: "批皮" },
    PinyinEntry { py: "pian", cands: "片" },
    PinyinEntry { py: "piao", cands: "票" },
    PinyinEntry { py: "pin", cands: "品频" },
    PinyinEntry { py: "ping", cands: "平屏评" },
    PinyinEntry { py: "po", cands: "破" },
    PinyinEntry { py: "pu", cands: "普" },
    PinyinEntry { py: "qi", cands: "起其七期气启" },
    PinyinEntry { py: "qian", cands: "前千签" },
    PinyinEntry { py: "qiang", cands: "强" },
    PinyinEntry { py: "qiao", cands: "桥" },
    PinyinEntry { py: "qie", cands: "切且" },
    PinyinEntry { py: "qin", cands: "亲" },
    PinyinEntry { py: "qing", cands: "请清轻" },
    PinyinEntry { py: "qingqiu", cands: "请求" },
    PinyinEntry { py: "qiu", cands: "求球" },
    PinyinEntry { py: "qu", cands: "去区取" },
    PinyinEntry { py: "quan", cands: "全权" },
    PinyinEntry { py: "que", cands: "确缺" },
    PinyinEntry { py: "qun", cands: "群" },
    PinyinEntry { py: "ran", cands: "然" },
    PinyinEntry { py: "rang", cands: "让" },
    PinyinEntry { py: "ren", cands: "人认任" },
    PinyinEntry { py: "reng", cands: "仍" },
    PinyinEntry { py: "ri", cands: "日" },
    PinyinEntry { py: "rong", cands: "容融" },
    PinyinEntry { py: "ru", cands: "如入" },
    PinyinEntry { py: "ruan", cands: "软" },
    PinyinEntry { py: "ruo", cands: "若" },
    PinyinEntry { py: "san", cands: "三" },
    PinyinEntry { py: "se", cands: "色" },
    PinyinEntry { py: "sen", cands: "森" },
    PinyinEntry { py: "sha", cands: "杀" },
    PinyinEntry { py: "shan", cands: "删山" },
    PinyinEntry { py: "shanchu", cands: "删除" },
    PinyinEntry { py: "shang", cands: "上商" },
    PinyinEntry { py: "shao", cands: "少" },
    PinyinEntry { py: "she", cands: "设" },
    PinyinEntry { py: "shen", cands: "什深身神审" },
    PinyinEntry { py: "sheng", cands: "生声省" },
    PinyinEntry { py: "shezhi", cands: "设置" },
    PinyinEntry { py: "shi", cands: "是时事十实使试识" },
    PinyinEntry { py: "shibai", cands: "失败" },
    PinyinEntry { py: "shou", cands: "手收首受" },
    PinyinEntry { py: "shu", cands: "数书输树" },
    PinyinEntry { py: "shuang", cands: "双" },
    PinyinEntry { py: "shui", cands: "水谁" },
    PinyinEntry { py: "shun", cands: "顺" },
    PinyinEntry { py: "shuo", cands: "说" },
    PinyinEntry { py: "si", cands: "四私思司" },
    PinyinEntry { py: "song", cands: "送松" },
    PinyinEntry { py: "sou", cands: "搜" },
    PinyinEntry { py: "su", cands: "速素" },
    PinyinEntry { py: "suan", cands: "算" },
    PinyinEntry { py: "sui", cands: "随" },
    PinyinEntry { py: "suo", cands: "所锁" },
    PinyinEntry { py: "ta", cands: "他她它" },
    PinyinEntry { py: "tai", cands: "台太态" },
    PinyinEntry { py: "tan", cands: "谈探" },
    PinyinEntry { py: "tang", cands: "堂" },
    PinyinEntry { py: "tao", cands: "套" },
    PinyinEntry { py: "te", cands: "特" },
    PinyinEntry { py: "ti", cands: "体提题" },
    PinyinEntry { py: "tian", cands: "天添" },
    PinyinEntry { py: "tiao", cands: "条调" },
    PinyinEntry { py: "ting", cands: "听停" },
    PinyinEntry { py: "tong", cands: "通同统" },
    PinyinEntry { py: "tou", cands: "头投" },
    PinyinEntry { py: "tu", cands: "图" },
    PinyinEntry { py: "tuan", cands: "团" },
    PinyinEntry { py: "tui", cands: "推退" },
    PinyinEntry { py: "tuo", cands: "拖" },
    PinyinEntry { py: "wai", cands: "外" },
    PinyinEntry { py: "wan", cands: "完万晚" },
    PinyinEntry { py: "wang", cands: "网王望忘" },
    PinyinEntry { py: "wei", cands: "为位未微维" },
    PinyinEntry { py: "wen", cands: "文问闻稳" },
    PinyinEntry { py: "wenjian", cands: "文件" },
    PinyinEntry { py: "wo", cands: "我握" },
    PinyinEntry { py: "wu", cands: "无五物务" },
    PinyinEntry { py: "xi", cands: "西息系喜细" },
    PinyinEntry { py: "xia", cands: "下夏" },
    PinyinEntry { py: "xian", cands: "先现显线" },
    PinyinEntry { py: "xiang", cands: "想向相象项" },
    PinyinEntry { py: "xiao", cands: "小消效" },
    PinyinEntry { py: "xiaoxi", cands: "消息" },
    PinyinEntry { py: "xiazai", cands: "下载" },
    PinyinEntry { py: "xie", cands: "写些协" },
    PinyinEntry { py: "xin", cands: "新心信" },
    PinyinEntry { py: "xing", cands: "行性星" },
    PinyinEntry { py: "xiu", cands: "修" },
    PinyinEntry { py: "xu", cands: "需许序" },
    PinyinEntry { py: "xuan", cands: "选" },
    PinyinEntry { py: "xue", cands: "学" },
    PinyinEntry { py: "xun", cands: "寻训" },
    PinyinEntry { py: "ya", cands: "压" },
    PinyinEntry { py: "yan", cands: "言严验演" },
    PinyinEntry { py: "yang", cands: "样" },
    PinyinEntry { py: "yao", cands: "要" },
    PinyinEntry { py: "ye", cands: "也页夜" },
    PinyinEntry { py: "yi", cands: "一以已移" },
    PinyinEntry { py: "yin", cands: "因引音" },
    PinyinEntry { py: "ying", cands: "应影硬" },
    PinyinEntry { py: "yong", cands: "用永" },
    PinyinEntry { py: "you", cands: "有友由右又" },
    PinyinEntry { py: "youjian", cands: "邮件" },
    PinyinEntry { py: "yu", cands: "与于语预域" },
    PinyinEntry { py: "yuan", cands: "原元远源" },
    PinyinEntry { py: "yue", cands: "月约" },
    PinyinEntry { py: "yun", cands: "运云" },
    PinyinEntry { py: "zai", cands: "在再载" },
    PinyinEntry { py: "zan", cands: "暂赞" },
    PinyinEntry { py: "zao", cands: "早造" },
    PinyinEntry { py: "ze", cands: "则" },
    PinyinEntry { py: "zeng", cands: "增" },
    PinyinEntry { py: "zhan", cands: "展站" },
    PinyinEntry { py: "zhang", cands: "张长账" },
    PinyinEntry { py: "zhanghu", cands: "账户" },
    PinyinEntry { py: "zhao", cands: "找照" },
    PinyinEntry { py: "zhe", cands: "这者" },
    PinyinEntry { py: "zhen", cands: "真" },
    PinyinEntry { py: "zheng", cands: "正整证" },
    PinyinEntry { py: "zhi", cands: "之只知直值制" },
    PinyinEntry { py: "zhifu", cands: "支付" },
    PinyinEntry { py: "zhong", cands: "中重种" },
    PinyinEntry { py: "zhongduan", cands: "终端" },
    PinyinEntry { py: "zhou", cands: "周" },
    PinyinEntry { py: "zhu", cands: "主注" },
    PinyinEntry { py: "zhuan", cands: "转" },
    PinyinEntry { py: "zhuang", cands: "装状" },
    PinyinEntry { py: "zhui", cands: "追" },
    PinyinEntry { py: "zhun", cands: "准" },
    PinyinEntry { py: "zhuo", cands: "桌" },
    PinyinEntry { py: "zi", cands: "自字子资" },
    PinyinEntry { py: "zong", cands: "总" },
    PinyinEntry { py: "zou", cands: "走" },
    PinyinEntry { py: "zu", cands: "组" },
    PinyinEntry { py: "zui", cands: "最" },
    PinyinEntry { py: "zun", cands: "尊" },
    PinyinEntry { py: "zuo", cands: "做作左座" },
];

pub enum ImeKeyResult<'a> {
    Ignored,
    Consumed,
    Commit(&'a str),
    CommitOwned([u8; 24], usize),
}

#[derive(Clone, Copy)]
pub struct PinyinIme {
    pub enabled: bool,
    pub preedit: [u8; IME_MAX_COMPOSITION],
    pub preedit_len: usize,
    pub page: usize,
}

impl PinyinIme {
    pub const fn new() -> Self {
        Self {
            enabled: false,
            preedit: [0; IME_MAX_COMPOSITION],
            preedit_len: 0,
            page: 0,
        }
    }

    pub fn preedit_str(&self) -> &str {
        core::str::from_utf8(&self.preedit[..self.preedit_len]).unwrap_or("")
    }

    pub fn toggle(&mut self) {
        self.enabled = !self.enabled;
        self.clear();
    }

    pub fn clear(&mut self) {
        self.preedit_len = 0;
        self.page = 0;
    }

    pub fn matching_entry(&self) -> Option<&'static PinyinEntry> {
        if self.preedit_len == 0 {
            return None;
        }
        let q = self.preedit_str();
        // Exact match first, otherwise shortest prefix match
        let mut exact: Option<&'static PinyinEntry> = None;
        let mut prefix: Option<&'static PinyinEntry> = None;
        for e in PINYIN_LEXICON {
            if e.py == q {
                exact = Some(e);
                break;
            }
            if prefix.is_none() && e.py.starts_with(q) {
                prefix = Some(e);
            }
        }
        exact.or(prefix)
    }

    /// Fill up to `IME_PAGE_SIZE` UTF-8 candidate slices (either whole phrase or single char).
    pub fn current_candidates(&self, out: &mut [&'static str; IME_PAGE_SIZE]) -> usize {
        let Some(entry) = self.matching_entry() else {
            return 0;
        };
        // If multi-syllable phrase (> 4 chars and exact match), treat whole string as 1 candidate.
        if entry.py.len() >= 5 && entry.py == self.preedit_str() {
            if self.page == 0 {
                out[0] = entry.cands;
                return 1;
            }
            return 0;
        }
        let skip = self.page * IME_PAGE_SIZE;
        let mut count = 0usize;
        let mut idx = 0usize;
        for (byte_i, ch) in entry.cands.char_indices() {
            let next_i = byte_i + ch.len_utf8();
            if idx >= skip && count < IME_PAGE_SIZE {
                out[count] = &entry.cands[byte_i..next_i];
                count += 1;
            }
            idx += 1;
        }
        count
    }

    pub fn process_key(&mut self, key: i32, mods: u32) -> ImeKeyResult<'_> {
        let ctrl = (mods & crate::WM_KEY_MOD_CTRL) != 0;
        // Ctrl+Space toggles EN / 中文
        if ctrl && key == b' ' as i32 {
            self.toggle();
            return ImeKeyResult::Consumed;
        }
        if !self.enabled || ctrl {
            return ImeKeyResult::Ignored;
        }
        if (b'a'..=b'z').contains(&(key as u8)) {
            if self.preedit_len < IME_MAX_COMPOSITION {
                self.preedit[self.preedit_len] = key as u8;
                self.preedit_len += 1;
                self.page = 0;
            }
            return ImeKeyResult::Consumed;
        }
        if self.preedit_len == 0 {
            return ImeKeyResult::Ignored;
        }
        match key {
            0x08 | 0x7f => {
                self.preedit_len -= 1;
                self.page = 0;
                ImeKeyResult::Consumed
            }
            0x1b => {
                self.clear();
                ImeKeyResult::Consumed
            }
            0x0a | 0x0d => {
                let mut buf = [0u8; 24];
                let n = self.preedit_len.min(24);
                buf[..n].copy_from_slice(&self.preedit[..n]);
                self.clear();
                ImeKeyResult::CommitOwned(buf, n)
            }
            k if k == b' ' as i32 => {
                let mut cands = [""; IME_PAGE_SIZE];
                let n = self.current_candidates(&mut cands);
                if n > 0 {
                    let chosen = cands[0];
                    self.clear();
                    ImeKeyResult::Commit(chosen)
                } else {
                    let mut buf = [0u8; 24];
                    let len = self.preedit_len.min(24);
                    buf[..len].copy_from_slice(&self.preedit[..len]);
                    self.clear();
                    ImeKeyResult::CommitOwned(buf, len)
                }
            }
            k if (b'1' as i32..=b'6' as i32).contains(&k) => {
                let slot = (k as u8 - b'1') as usize;
                let mut cands = [""; IME_PAGE_SIZE];
                let n = self.current_candidates(&mut cands);
                if slot < n {
                    let chosen = cands[slot];
                    self.clear();
                    ImeKeyResult::Commit(chosen)
                } else {
                    ImeKeyResult::Consumed
                }
            }
            k if k == b'=' as i32 || k == b'.' as i32 || k == b']' as i32 => {
                let next_page = self.page + 1;
                self.page = next_page;
                let mut cands = [""; IME_PAGE_SIZE];
                if self.current_candidates(&mut cands) == 0 {
                    self.page = 0;
                }
                ImeKeyResult::Consumed
            }
            k if k == b'-' as i32 || k == b',' as i32 || k == b'[' as i32 => {
                self.page = self.page.saturating_sub(1);
                ImeKeyResult::Consumed
            }
            _ => ImeKeyResult::Ignored,
        }
    }
}
