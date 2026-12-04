package com.ironvault.app

/**
 * A compact, offline password-strength estimator in the spirit of zxcvbn (Dropbox).
 * It is NOT the real zxcvbn: it uses a small built-in list of common passwords and common
 * English words, l33t-speak normalisation, and pattern penalties (sequences, repeats, years).
 * It exists to reject weak MASTER passwords; it can be wrong at the margins.
 *
 * Scores: 0 very weak, 1 weak, 2 fair, 3 strong, 4 very strong.
 * Master passwords must reach score 3 (roughly >= 10^8 guesses) and never appear on the
 * common-password list - "Password1234!" fails.
 */
object PasswordStrength {

    // The most common real-world passwords (top of the public "worst passwords" lists).
    private val COMMON_PASSWORDS = setOf(
        "123456", "password", "123456789", "12345678", "12345", "qwerty", "1234567890", "1234567",
        "111111", "123123", "abc123", "1234", "password1", "iloveyou", "000000", "qwerty123",
        "1q2w3e4r", "qwertyuiop", "monkey", "dragon", "654321", "123321", "666666",
        "123654", "superman", "letmein", "welcome", "login", "admin", "admin123",
        "administrator", "root", "toor", "pass123", "password123", "password1234", "passw0rd",
        "p@ssw0rd", "p@ssword", "passwd", "secret", "sunshine", "princess",
        "charlie", "shadow", "master", "jordan23", "harley", "ranger", "buster", "tigger", "soccer",
        "hockey", "killer", "george", "sexy", "andrew", "charlie1", "jessica", "pepper", "zaq12wsx",
        "football", "baseball", "basketball", "starwars", "pokemon", "samsung", "google", "facebook",
        "youtube", "amazon", "netflix", "spotify", "apple", "android", "windows", "linux", "computer",
        "internet", "whatever", "freedom", "lol123", "lovely", "family", "friends", "hello", "hello123",
        "helloworld", "trustno1", "hunter2", "changeme", "default",
        "system", "matrix", "ninja", "azerty", "qwe123", "qazwsx", "1qaz2wsx", "abc123456", "a123456",
        "123qwe", "qweasd", "asd123", "zxcvbnm", "asdfgh", "asdfghjkl", "qwerty12", "iloveyou1",
        "iloveyou2", "teamo", "tequiero", "jesus", "jesus123", "christ", "heaven", "angel",
        "angel1", "love", "love123", "lover", "liverpool", "chelsea", "arsenal", "barcelona",
        "realmadrid", "manchester", "juventus", "marseille", "cricket", "gamer", "gaming",
        "minecraft", "fortnite", "roblox", "steam", "valorant", "wizard",
        "phoenix", "snoopy", "mickey",
        "minnie", "disney", "purple", "orange", "yellow", "cookie", "chocolate", "coffee", "beer",
        "wine", "vodka", "whisky", "money", "cash", "million", "billion", "diamond", "platinum",
        "summer", "winter", "spring", "autumn", "january", "february", "october", "december",
        "monday", "friday", "sunday", "birthday", "pokemon123", "daniel", "thomas", "hannah",
        "amanda", "nicole", "jennifer", "michelle", "ashley", "samantha", "alexander", "anthony",
        "joshua", "matthew", "michael", "christopher", "jackson", "aaron", "adam", "alan", "albert",
        "alex", "alexandra", "alice", "alicia", "amber", "amir", "amy", "andrea", "andreas", "anna",
        "anne", "antonio", "arjun", "bella", "brandon",
        "brian", "carlos", "carmen", "caroline", "catherine", "cesar", "chris", "christian", "cindy",
        "claire", "clara", "colin", "connor", "cynthia", "david", "dennis", "derek", "diego",
        "edward", "edwin", "elena", "elizabeth", "emily", "emma", "eric", "erica", "eva", "felix",
        "fernando", "francis", "frank", "gabriel", "gary", "gina", "harry", "heather",
        "helen", "henry", "hugo", "ibrahim", "irene", "isaac", "isabella", "ivan", "jack", "jacob",
        "james", "jamie", "jane", "jason", "jean", "jeffrey", "jeremy", "jimmy", "joanna", "john",
        "johnny", "jonathan", "jose", "joseph", "julia", "julian", "julie", "kevin", "karen", "kelly",
        "kenneth", "kimberly", "kyle", "laura", "lauren", "lawrence", "leo", "leon", "linda", "lisa",
        "louis", "lucas", "luis", "lydia", "marcus", "margaret", "maria", "marie", "mario",
        "mark", "martha", "martin", "mary", "megan", "melissa", "miguel", "monica", "morgan", "nancy",
        "natalie", "nathan", "nicholas", "nicolas", "nikita", "nina", "noah", "olivia",
        "omar", "oscar", "pamela", "patricia", "patrick", "paul", "pedro", "peter", "philip", "phoebe",
        "rachel", "rahul", "ralph", "randy", "ravi", "rebecca",
        "richard", "robert", "roberto", "roger", "ronald", "rosa", "roy", "russell", "samuel",
        "sandra", "sara", "sarah", "scott", "sean", "sharon", "shirley", "sophia", "stephen",
        "steve", "steven", "susan", "sylvia", "teresa", "terry", "tiffany", "timothy", "tina", "toby",
        "tony", "tracy", "tyler", "vanessa", "victor", "victoria", "vincent", "walter",
        "william", "willie", "zachary", "ali", "ace",
        "badboy", "bandit", "barney", "bigdog", "bigdaddy", "blazer", "bobo", "bonnie", "boomer",
        "bulldog", "camaro", "captain", "cassandra", "chester", "chicken", "chopper", "clover", "cooper",
        "cosmo", "cowboy", "crystal", "cutie", "dallas", "dancer", "dexter", "dolores", "dolphin",
        "dominator", "donald", "dylan", "eagle", "eagle1", "elvis",
        "erin", "escort", "falcon", "ferrari", "fisher", "fluffy", "flyers",
        "franky", "freddy", "fritz", "gandalf", "gateway", "gator", "gemini", "genesis", "gentle",
        "gizmo", "golfer", "gordon", "gretzky", "griffin", "guitar", "hammer", "hawaii", "hawk",
        "hendrix", "hermes", "homer", "honda",
        "hornet", "house", "hurricane", "iceberg", "imperial", "ironman", "jaguar",
        "jasmine", "jazz", "jericho", "jockey", "joker", "jordan", "kathleen", "katie", "kevin1",
        "killer1", "king", "kingdom", "knight", "koala", "krishna", "kristina", "lancer", "laptop",
        "legend", "letmein1", "libra", "lion", "lionking", "lizard", "loki", "london", "lucky",
        "lucky1", "lulu", "luna", "luxury", "maddie", "madison",
        "magnum", "mallory", "mammoth", "marine", "mars",
        "marvin", "maverick", "maxwell", "mayhem", "melanie", "melvin", "mercedes", "mercury",
        "merlin", "metallica", "midnight", "mike", "mirage", "missy", "molly", "monalisa",
        "monkey1", "monster", "montana", "moon", "motorola", "mountain", "mouse",
        "mozart", "muffin", "mustang", "nascar", "naughty", "nevada", "newyork", "nicola",
        "nikki", "nirvana", "norman", "north", "nuclear", "oasis", "oliver", "omega",
        "onelove", "online", "orca", "panther", "panda",
        "pantera", "passion", "peaches", "peanut", "pearljam", "pebbles", "pentium",
        "pepper1", "pete", "phantom", "philips", "philly", "picard", "pierre", "piglet",
        "pilgrim", "pizza", "playboy", "pleasure", "polaris", "polarbear", "police", "popcorn",
        "power", "prince", "printer", "prophet", "pumpkin", "puppet", "puppy", "qazxsw",
        "qweasdzxc", "queen", "rabbit", "racing", "raider", "rainbow", "realtor", "red123",
        "redbone", "redskin", "richie", "ripper", "rising", "roadrunner", "robin", "robinhood",
        "rockstar", "rodman", "roman", "ronnie", "rooster", "rosebud", "rover", "royal", "runner",
        "rush2112", "sabrina", "sammy", "samsung1", "sandy", "sassy", "saturn", "scarface",
        "scorpio", "scorpion", "sebastian", "seeker", "shaggy", "shark", "shelby", "sherlock",
        "shorty", "shrek", "sierra", "silvia",
        "simba", "skippy", "skywalker", "slayer", "smile", "smokey", "snickers", "snowball",
        "socrates", "soldier", "sparky", "spider", "spike",
        "splinter", "spooky", "sport", "spot", "spunky", "stacy", "starcraft", "stardust", "stealth",
        "stephanie", "stormy", "stuart", "summer1", "sunflower", "sunset",
        "superstar", "sweety", "sweetie", "sydney", "sylvester", "tacoma", "tanner",
        "tanya", "tarzan", "tattoo", "taxman", "tequila", "terminator", "test123",
        "thunder", "thumper", "tickle", "tiger", "timber", "tinker", "titanic", "topdog",
        "topgun", "tornado", "tractor", "travis", "trooper", "tucker", "turtle", "twilight",
        "uncle", "undertaker", "unicorn", "usmc", "utopia", "vader", "valencia",
        "valerie", "valiant", "veritas", "vertigo", "viper", "virgin", "vision", "voyager",
        "warrior", "water", "weasel", "welcome1", "whatever1", "whisky1", "whitney", "wildcat",
        "windmill", "winner", "winston", "wisdom", "wolf", "wolfie", "wolfgang", "wonder", "wombat",
        "wrangler", "xavier", "yamaha", "yankee", "yellowstone", "zebra",
        "zeus", "zidane", "zipper", "zombie", "zxasqw12",
    )

    // A dictionary of common English words, so that multi-word passphrases are scored
    // as dictionary builds instead of as random characters.
    private val COMMON_WORDS = setOf(
        "able", "about", "above", "accept", "across", "action", "actor", "add", "admit", "adult",
        "after", "again", "against", "age", "agent", "agree", "air", "airport", "alarm", "album",
        "all", "allow", "almost", "alone", "along", "already", "also", "although", "always", "amazing",
        "among", "amount", "ancient", "anger", "angle", "animal", "ankle", "answer", "ant",
        "apple", "area", "argue", "arm", "around", "arrive", "arrow", "art", "artist", "ask",
        "asleep", "attack", "attempt", "attention", "autumn", "available", "average", "avoid", "baby", "back",
        "bacon", "bad", "bag", "bake", "balance", "ball", "bamboo", "banana", "band", "bank",
        "bar", "barn", "base", "basin", "basket", "bat", "bath", "battle", "beach", "beak",
        "beam", "bean", "bear", "beat", "beautiful", "become", "bed", "bee", "beef", "before",
        "begin", "behind", "believe", "bell", "below", "belt", "bench", "berry", "beside", "best",
        "better", "between", "beyond", "big", "bike", "bill", "bird", "birth", "biscuit", "bit",
        "black", "blade", "blank", "blanket", "bleed", "blind", "block", "blood", "bloom", "blue",
        "board", "boat", "body", "boil", "bomb", "bone", "book", "border", "born", "borrow",
        "both", "bottle", "bottom", "bounce", "bowl", "box", "boy", "brain", "branch", "brave",
        "bread", "break", "breakfast", "breath", "brick", "bridge", "bright", "bring", "broad", "brother",
        "brown", "brush", "bubble", "bucket", "buffalo", "build", "bullet", "bundle", "burn", "burst",
        "bus", "bush", "business", "busy", "butter", "button", "buy", "cabbage", "cabin", "cable",
        "cactus", "cake", "calendar", "call", "calm", "camera", "camp", "canal", "candle",
        "candy", "cannon", "canoe", "canvas", "canyon", "capital", "captain", "car", "carbon", "card",
        "care", "careful", "cargo", "carpet", "carry", "case", "cash", "castle", "casual", "cat",
        "catch", "cause", "cave", "ceiling", "cell", "cent", "center", "central", "century", "cereal",
        "certain", "chain", "chair", "chalk", "chance", "change", "chapter", "charge", "chart", "chase",
        "cheap", "check", "cheese", "chef", "cherry", "chest", "chew", "chicken", "chief", "child",
        "chimney", "choice", "choose", "church", "cigar", "circle", "city", "civil", "claim", "clap",
        "class", "clean", "clear", "clerk", "clever", "click", "cliff", "climb", "clock",
        "close", "cloth", "cloud", "club", "clue", "cluster", "coast", "coat", "code", "coffee",
        "coin", "cold", "collar", "collect", "college", "column", "comb", "come", "comfort", "comic",
        "common", "company", "compare", "compete", "computer", "concept", "concern", "concert", "confess",
        "connect", "consider", "constant", "contact", "contain", "content", "contest", "control", "convert", "cook",
        "cool", "copy", "core", "corn", "corner", "correct", "cost", "cotton", "couch", "count",
        "country", "couple", "courage", "course", "cousin", "cover", "cow", "crack", "cradle", "crash",
        "cream", "create", "creature", "credit", "creek", "crew", "cricket", "crime", "crisp", "critic",
        "crop", "cross", "crowd", "crown", "cruel", "crush", "cry", "crystal", "cube", "cup",
        "cupboard", "curious", "current", "curtain", "curve", "custom", "customer", "cut", "cycle", "dad",
        "daily", "damage", "dance", "danger", "dare", "dark", "data", "date", "daughter", "day",
        "dead", "deal", "dear", "death", "debate", "debt", "decade", "decide", "deep", "deer",
        "defeat", "defend", "degree", "delay", "delete", "demand", "dental", "depend", "deposit", "desk",
        "despite", "dessert", "detail", "detect", "develop", "device", "dial", "diamond", "dictionary", "die",
        "diet", "differ", "difficult", "dig", "digital", "dinner", "dinosaur", "direct", "dirt",
        "discover", "discuss", "disease", "dish", "dismiss", "display", "distance", "divide", "divorce", "do",
        "doctor", "document", "dog", "doll", "dollar", "dolphin", "domain", "donate", "donkey", "door",
        "double", "doubt", "down", "dozen", "draft", "drag", "dragon", "drain", "drama", "draw",
        "dream", "dress", "drift", "drink", "drive", "drop", "drought", "drown", "drug", "drum",
        "dry", "duck", "dust", "duty", "eagle", "ear", "early", "earn", "earth", "ease",
        "east", "easy", "eat", "echo", "eclipse", "edge", "editor", "educate", "effect", "effort",
        "egg", "eight", "either", "elbow", "elder", "elect", "electric", "elegant", "element", "elephant",
        "eleven", "else", "email", "ember", "emerge", "emotion", "employ", "empty", "enable",
        "end", "enemy", "energy", "engine", "enjoy", "enough", "enter", "entire", "envelope", "envy",
        "equal", "escape", "essay", "estate", "eternal", "evening", "event", "ever", "every", "evolve",
        "exact", "example", "excellent", "except", "exchange", "excite", "excuse", "exercise", "exist", "expand",
        "expect", "expense", "expert", "explain", "explore", "export", "expose", "extra", "eye", "fabric",
        "face", "fact", "factor", "fade", "fail", "fair", "fall", "false", "family", "famous",
        "fan", "fancy", "far", "farm", "fashion", "fast", "fat", "fate", "father", "fault",
        "favor", "fear", "feast", "feather", "fee", "feed", "feel", "feet", "fence", "fern",
        "ferry", "fever", "few", "fiber", "fiction", "field", "fierce", "fifteen", "figure", "file",
        "fill", "film", "filter", "final", "find", "fine", "finger", "finish", "fire", "firm",
        "first", "fish", "fist", "fit", "five", "fix", "flag", "flame", "flash", "flat",
        "flavor", "flee", "flesh", "float", "flock", "flood", "floor", "flour", "flow", "flower",
        "flute", "fly", "focus", "fog", "fold", "follow", "food", "fool", "foot", "force",
        "forest", "forget", "fork", "form", "fortune", "forward", "fossil", "found", "four", "fox",
        "fragile", "frame", "free", "freeze", "frequent", "fresh", "friend", "frog", "front", "frost",
        "frown", "fruit", "fuel", "full", "fun", "function", "fund", "funny", "furnace", "future",
        "gadget", "gain", "galaxy", "gallery", "game", "gap", "garage", "garden", "garlic", "gas",
        "gate", "gather", "gauge", "gear", "geese", "gentle", "genuine", "gesture", "ghost", "giant",
        "gift", "ginger", "giraffe", "girl", "give", "glad", "glass", "glide", "globe", "glory",
        "glove", "glow", "glue", "go", "goal", "goat", "gold", "golf", "good", "goose",
        "govern", "gown", "grab", "grace", "grade", "grain", "grand", "granite", "grape", "grass",
        "grave", "gravity", "gray", "great", "green", "greet", "grid", "grief", "grill", "grin",
        "grocery", "ground", "group", "grow", "guard", "guess", "guest", "guide", "guitar", "gum",
        "gun", "gutter", "gym", "habit", "hair", "half", "hall", "hamburger", "hammer", "hand",
        "handle", "hang", "happen", "happy", "harbor", "hard", "hare", "harm", "harp", "harvest",
        "hat", "hatch", "hate", "have", "hawk", "hay", "head", "heal", "health", "hear",
        "heart", "heat", "heavy", "hedge", "heel", "height", "helmet", "help", "hen", "herb",
        "here", "hero", "hidden", "hide", "high", "hike", "hill", "hint", "hire", "history",
        "hive", "hobby", "hockey", "hold", "hole", "holiday", "home", "honey", "honor", "hood",
        "hoof", "hook", "hope", "horn", "horse", "hospital", "host", "hot", "hour", "house",
        "hover", "how", "huge", "human", "humble", "humor", "hundred", "hungry", "hunt", "hurry",
        "husband", "hut", "ice", "icon", "idea", "identify", "idle", "igloo", "ignore", "ill",
        "image", "imagine", "impact", "improve", "impulse", "inch", "include", "income", "increase",
        "index", "indicate", "indoor", "industry", "infant", "inform", "initial", "injure", "inner",
        "innocent", "input", "insect", "inside", "insist", "inspect", "install", "instead", "insult",
        "intend", "interest", "internal", "internet", "interview", "into", "invite", "involve", "iron", "island",
        "issue", "item", "ivory", "jacket", "jaguar", "jam", "january", "jar", "jaw", "jazz",
        "jealous", "jeans", "jeep", "jet", "jewel", "job", "join", "joke", "journey", "joy",
        "judge", "juice", "july", "jump", "june", "jungle", "junior", "junk", "just", "kangaroo",
        "keep", "kettle", "key", "keyboard", "kick", "kid", "kidney", "kill", "kind", "king",
        "kiss", "kitchen", "kite", "kitten", "knee", "knife", "knit", "knock", "knot", "know",
        "labor", "lace", "lack", "lake", "lamp", "land", "lane", "language", "lantern", "lap",
        "large", "last", "late", "laugh", "launch", "laundry", "lava", "law", "lawn", "lawyer",
        "layer", "lazy", "lead", "leaf", "league", "lean", "learn", "leave", "left",
        "leg", "legal", "lemon", "lend", "length", "lens", "leopard", "less", "lesson", "let",
        "letter", "level", "library", "license", "lid", "life", "lift", "light", "lily", "limb",
        "lime", "limit", "line", "link", "lion", "lip", "liquid", "list", "listen", "little",
        "live", "lizard", "load", "loaf", "loan", "lobster", "local", "lock", "lodge", "log",
        "logic", "lonely", "long", "look", "loop", "lottery", "loud", "lounge", "love", "low",
        "loyal", "lucky", "lumber", "lunch", "lung", "luxury", "machine", "magic", "magnet", "mail",
        "main", "maintain", "major", "make", "mammal", "manage", "mango", "manner",
        "many", "map", "marble", "march", "mark", "market", "marriage", "marshal", "mask",
        "mass", "master", "mat", "match", "matter", "mature", "mayor", "meadow", "meal",
        "mean", "measure", "meat", "mechanic", "medal", "media", "medical", "meet", "melon", "member",
        "memory", "mend", "mention", "menu", "mercy", "mere", "merge", "merit", "merry", "metal",
        "meteor", "method", "meter", "middle", "midnight", "might", "mild", "mile", "milk", "mill",
        "million", "mind", "mine", "mineral", "mint", "minute", "miracle", "mirror", "mist", "mix",
        "mixture", "mobile", "model", "modern", "modest", "moment", "money", "monitor", "monkey", "month",
        "mood", "moon", "moral", "morning", "mosquito", "mother", "motion", "motor", "mountain", "mouse",
        "mouth", "move", "movie", "much", "mud", "muffin", "multiply", "museum", "mushroom", "music",
        "must", "mutual", "mystery", "myth", "nail", "name", "napkin", "narrow", "nation",
        "native", "natural", "nature", "near", "neat", "neck", "need", "needle", "negative", "neighbor",
        "neither", "nerve", "nest", "net", "network", "neutral", "never", "new", "news", "next",
        "nice", "night", "nine", "noble", "nobody", "noise", "noon", "north", "nose",
        "note", "nothing", "notice", "novel", "now", "nowhere", "nuclear", "number", "nurse", "nut",
        "oak", "obey", "object", "observe", "obtain", "ocean", "october", "odd", "offer", "office",
        "often", "oil", "okay", "old", "olive", "omega", "once", "one", "onion", "online",
        "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit", "orchard", "orchestra",
        "order", "ordinary", "organ", "origin", "ornament", "orphan", "other", "otter", "ought", "ounce",
        "our", "out", "outdoor", "outer", "output", "outside", "oval", "oven", "over", "own",
        "owner", "oxygen", "oyster", "pace", "pack", "page", "paid", "pain", "paint", "pair",
        "palace", "pale", "palm", "pan", "panda", "panel", "panic", "panther", "pant", "paper",
        "parent", "park", "parrot", "part", "partner", "party", "pass", "passage", "passenger", "passport",
        "past", "pasta", "paste", "pastel", "pastry", "patch", "path", "patient", "patio", "patrol",
        "pattern", "pause", "pave", "paw", "pay", "payment", "peace", "peach", "peak", "peanut",
        "pearl", "pebble", "pedal", "peel", "pen", "pencil", "penguin", "pension", "people", "pepper",
        "perfect", "perform", "perhaps", "period", "permit", "person", "pet", "phone", "photo", "phrase",
        "physical", "piano", "pick", "picnic", "picture", "pie", "piece", "pig", "pigeon", "pile",
        "pilot", "pin", "pine", "pink", "pint", "pioneer", "pipe", "pistol", "pit", "pitch",
        "pizza", "place", "plain", "plan", "plane", "planet", "plank", "plant", "plaster", "plastic",
        "plate", "platform", "play", "player", "please", "pleasure", "pledge", "plenty", "plot",
        "plug", "plum", "plunge", "pocket", "poem", "poet", "point", "poison", "poke", "polar",
        "pole", "police", "policy", "polish", "polite", "pond", "pony", "pool", "poor", "popcorn",
        "popular", "porch", "port", "portion", "position", "possible", "post", "postage", "pot", "potato",
        "pour", "poverty", "powder", "power", "praise", "pray", "prefer", "prepare", "present", "president",
        "press", "pressure", "pretend", "pretty", "prevent", "price", "pride", "primary", "prince", "print",
        "prior", "prison", "private", "prize", "probably", "problem", "proceed", "process", "produce", "product",
        "profile", "profit", "program", "project", "promise", "prompt", "proof", "proper", "protect", "proud",
        "prove", "provide", "public", "pudding", "pump", "pumpkin", "punch", "puppy", "purchase", "pure",
        "purple", "purpose", "pursue", "push", "put", "puzzle", "pyramid", "quality", "quantum", "quarrel",
        "queen", "quest", "question", "quick", "quiet", "quilt", "quit", "quite", "quota", "quote",
        "rabbit", "race", "rack", "radar", "radio", "rail", "rain", "raise", "rally", "ranch",
        "random", "range", "rank", "rapid", "rare", "rat", "rate", "rather", "raven", "raw",
        "razor", "reach", "react", "read", "ready", "real", "reap", "reason", "rebel", "receipt",
        "receive", "recipe", "record", "recover", "recruit", "red", "reduce", "reed", "refer", "reflect",
        "reform", "refuse", "regard", "region", "regret", "regular", "reject", "relate", "relax", "release",
        "relief", "remain", "remedy", "remind", "remote", "remove", "render", "renew", "rent", "repair",
        "repeat", "replace", "report", "request", "rescue", "research", "reserve", "resist", "resolve", "resort",
        "resource", "respect", "respond", "rest", "restaurant", "result", "resume", "retail", "retain", "retire",
        "return", "reveal", "review", "revise", "reward", "rhythm", "ribbon", "rice", "rich", "ride",
        "ridge", "rifle", "right", "rigid", "ring", "rinse", "ripple", "rise", "risk", "ritual",
        "rival", "river", "road", "roam", "roar", "roast", "rob", "robin", "robot", "rock",
        "rocket", "rod", "rogue", "role", "roll", "roof", "room", "root", "rope", "rose",
        "rotate", "rough", "round", "route", "routine", "row", "royal", "rub", "rubber", "rude",
        "rug", "ruin", "rule", "run", "rural", "rush", "rust", "sacred", "sad", "saddle",
        "safe", "sail", "salad", "salary", "sale", "salmon", "salt", "same", "sample", "sand",
        "satin", "sauce", "sausage", "save", "saw", "say", "scale", "scan", "scar", "scarf",
        "scatter", "scene", "scent", "scheme", "school", "science", "scissors", "scold", "scoop", "score",
        "scout", "scrap", "scratch", "screen", "script", "scroll", "seagull", "seal", "search",
        "season", "seat", "second", "secret", "section", "secure", "see", "seed", "seek", "seem",
        "seize", "seldom", "select", "self", "sell", "semester", "send", "senior", "sense", "sentence",
        "separate", "series", "serious", "sermon", "serve", "session", "set", "settle", "seven", "several",
        "severe", "shade", "shadow", "shake", "shall", "shallow", "shape", "share", "shark",
        "sharp", "shave", "sheep", "sheet", "shelf", "shell", "shelter", "sheriff", "shield", "shift",
        "shine", "ship", "shirt", "shock", "shoe", "shop", "shore", "short", "should", "shoulder",
        "shout", "show", "shower", "shrimp", "shrine", "shut", "sick", "side", "siege", "sigh",
        "sight", "sign", "signal", "silence", "silk", "silver", "similar", "simple", "since", "sing",
        "single", "sink", "sip", "siren", "sister", "sit", "site", "six", "size",
        "skate", "sketch", "ski", "skill", "skin", "skirt", "sky", "slab", "slam", "sleep",
        "slender", "slice", "slide", "slim", "slip", "slope", "slot", "slow", "small", "smart",
        "smell", "smile", "smoke", "smooth", "snake", "snap", "sneeze", "snow", "soak", "soap",
        "soccer", "social", "sock", "soda", "sofa", "soft", "soil", "solar", "soldier", "solid",
        "solution", "solve", "some", "son", "song", "soon", "soothe", "sorry", "sort", "soul",
        "sound", "soup", "sour", "source", "south", "space", "spade", "span", "spare", "spark",
        "speak", "spear", "special", "speed", "spell", "spend", "sphere", "spice", "spider", "spike",
        "spin", "spirit", "spit", "splash", "split", "spoil", "sponge", "spoon", "sport", "spot",
        "spread", "spring", "sprout", "square", "squeeze", "stable", "stadium", "staff", "stage", "stairs",
        "stamp", "stand", "staple", "star", "stare", "start", "state", "station", "status", "stay",
        "steady", "steak", "steal", "steam", "steel", "steep", "steer", "step", "stereo", "stern",
        "stew", "stick", "stiff", "still", "sting", "stir", "stock", "stomach", "stone", "stop",
        "store", "storm", "story", "stove", "strap", "straw", "stream", "street", "stress", "stretch",
        "stride", "strike", "string", "strip", "stripe", "stroke", "strong", "studio", "study", "stuff",
        "stumble", "style", "subject", "submit", "subtle", "suburb", "subway", "succeed", "such",
        "sudden", "suffer", "sugar", "suggest", "suit", "summer", "summit", "sun", "super",
        "supply", "support", "suppose", "sure", "surf", "surface", "surge", "surprise", "surround",
        "survey", "suspect", "swallow", "swamp", "swap", "swarm", "sway", "swear", "sweat", "sweater",
        "sweep", "sweet", "swell", "swim", "swing", "switch", "sword", "symbol", "sympathy", "system",
        "table", "tackle", "tactic", "tail", "take", "tale", "talent", "talk", "tall", "tank",
        "tap", "tape", "target", "task", "taste", "taxi", "tea", "teach", "team", "tear",
        "tease", "technique", "teeth", "telephone", "television", "tell", "temper", "temple", "tempt", "ten",
        "tenant", "tend", "tennis", "tension", "tent", "term", "terrible", "territory", "terror", "test",
        "text", "texture", "than", "thank", "that", "theater", "theme", "then", "theory", "there",
        "these", "thick", "thief", "thigh", "thin", "thing", "think", "third", "thirst", "this",
        "thorn", "thorough", "those", "though", "thought", "thread", "threat", "three", "throat", "throne",
        "through", "throw", "thumb", "thunder", "ticket", "tide", "tidy", "tie", "tiger", "tight",
        "tile", "time", "tin", "tiny", "tip", "tired", "title", "toad", "toast", "tobacco",
        "today", "toe", "together", "toilet", "token", "tomato", "tomorrow", "tone", "tongue", "tonight",
        "too", "tool", "tooth", "top", "topic", "torch", "tornado", "tortoise", "total", "touch",
        "tour", "tourist", "toward", "towel", "tower", "town", "toy", "trace", "track", "trade",
        "tradition", "traffic", "tragic", "trail", "train", "trait", "transfer", "transform", "translate",
        "trap", "trash", "travel", "tray", "treasure", "treat", "tree", "tremble", "trend", "trial",
        "tribe", "trick", "trip", "triumph", "trolley", "troop", "trophy", "tropical", "trouble",
        "trout", "truck", "true", "trumpet", "trunk", "trust", "truth", "try", "tube", "tuck",
        "tug", "tulip", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle", "tusk",
        "twelve", "twist", "two", "type", "typical", "ugly", "umbrella", "unable", "uncle", "under",
        "understand", "undo", "unfair", "unfold", "uniform", "unite", "unity", "universe", "unless", "until",
        "unusual", "up", "update", "upgrade", "upper", "upset", "urban", "urge", "usage", "use",
        "useful", "usual", "vacation", "vaccine", "vacuum", "valid", "valley", "value", "valve", "van",
        "vapor", "various", "vast", "vault", "veil", "velvet", "vendor", "venture", "venue",
        "verb", "verify", "verdict", "verse", "version", "very", "vessel", "veteran", "veto", "via",
        "viable", "vibrant", "vicious", "victory", "video", "view", "village", "vintage", "violin", "virtual",
        "virus", "visa", "visible", "vision", "visit", "visual", "vital", "vivid", "vocal", "voice",
        "volcano", "volume", "volunteer", "vote", "voyage", "wage", "waist", "wait", "wake", "walk",
        "wall", "wander", "want", "war", "ward", "warm", "warn", "warrior", "wash",
        "wasp", "waste", "watch", "water", "wave", "wax", "way", "weak", "wealth", "weapon",
        "wear", "weasel", "weather", "weave", "website", "wedding", "week", "weigh", "weird", "welcome",
        "welfare", "well", "west", "wet", "whale", "wheat", "wheel", "when", "where", "whisper",
        "whistle", "white", "whole", "whom", "why", "widen", "width", "wife", "wild",
        "will", "win", "wind", "window", "wine", "wing", "wink", "winter", "wipe", "wire",
        "wisdom", "wise", "wish", "with", "within", "without", "wizard", "wolf", "woman",
        "wonder", "wood", "wool", "word", "work", "world", "worm", "worry", "worth",
        "wound", "wrap", "wreck", "wrist", "write", "wrong", "yard", "yarn", "year", "yell",
        "yellow", "yes", "yesterday", "yet", "yogurt", "you", "young", "your", "zebra", "zero",
        "zone", "zoo",
    )

    // symbol-style l33t: these characters almost never appear in strong random passwords
    private val LEET_SYMBOLS = mapOf(
        '@' to 'a', '!' to 'i', '|' to 'l', '$' to 's', '+' to 't',
    )

    // digit-style l33t, only applied to digits that sit BETWEEN letters of a word
    // ("dr4g0n" -> "dragon") - never to digit runs like the "1234" of "password1234"
    private val LEET_DIGITS = mapOf(
        '4' to 'a', '8' to 'b', '3' to 'e', '6' to 'g', '9' to 'g',
        '1' to 'l', '0' to 'o', '5' to 's', '7' to 't', '2' to 'z',
    )

    private const val MIN_LEN = 12
    const val REQUIRED_SCORE = 3

    data class Result(
        val score: Int, // 0..4
        val label: String,
        val warnings: List<String>,
        val guessesLog10: Double,
    ) {
        val strongEnough: Boolean get() = score >= REQUIRED_SCORE
    }

    internal class Candidate(val cost: Double, val capScore: Int = 4)

    private fun log10(x: Double): Double = kotlin.math.ln(x) / kotlin.math.ln(10.0)

    private fun charPool(pw: String): Int {
        var pool = 0
        if (pw.any { it in 'a'..'z' }) pool += 26
        if (pw.any { it in 'A'..'Z' }) pool += 26
        if (pw.any { it in '0'..'9' }) pool += 10
        if (pw.any { !it.isLetterOrDigit() }) pool += 33
        return if (pool == 0) 26 else pool
    }

    private fun bruteforceCost(s: String): Double =
        if (s.isEmpty()) 0.0 else log10(charPool(s).toDouble()) * s.length

    private fun seqCost(run: String, alphabet: Int): Double =
        log10((alphabet * run.length * 2).toDouble())

    /** Reverts symbol l33t-speak: "p@ssword" -> "password". Digits are left alone. */
    private fun deleetSymbols(s: String): String = StringBuilder(s.length).apply {
        for (ch in s) append(LEET_SYMBOLS[ch] ?: ch)
    }.toString()

    /**
     * Reverts digits that sit BETWEEN letters of an alphanumeric run ("dr4g0n" -> "dragon").
     * Digit runs (years, "1234" suffixes) are kept as digits.
     */
    private fun skeletonDeleet(s: String): String {
        val out = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val ch = s[i]
            if (ch in '0'..'9' && i > 0 && i + 1 < s.length &&
                s[i - 1] in 'a'..'z' && s[i + 1] in 'a'..'z'
            ) {
                out.append(LEET_DIGITS[ch] ?: ch)
            } else {
                out.append(ch)
            }
            i++
        }
        return out.toString()
    }

    private fun isAscendingOrDescendingRun(run: String): Boolean {
        if (run.length < 3) return false
        var asc = 0; var desc = 0
        for (i in 1 until run.length) {
            if (run[i].code == run[i - 1].code + 1) asc++
            if (run[i].code == run[i - 1].code - 1) desc++
        }
        return asc >= run.length - 2 || desc >= run.length - 2
    }

    private val KEYBOARD_ROWS = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz")

    private fun containsKeyboardFragment(s: String): String? {
        for (row in KEYBOARD_ROWS) {
            if (row.length < 4) continue
            for (i in 0..row.length - 4) {
                val frag = row.substring(i, i + 4)
                if (s.contains(frag)) return frag
                if (s.contains(frag.reversed())) return frag.reversed()
            }
        }
        return null
    }

    /** All pattern candidates for one variant string (returns null if none found). */
    internal fun variantCandidates(v: String): List<Candidate>? {
        if (v.isEmpty()) return null
        val out = mutableListOf<Candidate>()

        // 1) the whole thing IS a common password
        if (COMMON_PASSWORDS.contains(v)) out.add(Candidate(2.2))

        // 2) a common password with digits/symbols appended ("password1234", "letmein!!12")
        val tail = Regex("^(.*?)(\\d{1,4})$").find(v)
        if (tail != null) {
            val head = tail.groupValues[1]
            val digits = tail.groupValues[2]
            if (COMMON_PASSWORDS.contains(head) && head.length >= 4) {
                // the appended digits are usually a year, "123", a birthday - cheap additions
                val digitCost = minOf(2.0 * digits.length, seqCost(digits, 10) + 1.0)
                out.add(Candidate(2.2 + digitCost, capScore = 2))
            }
        }

        // 3) the whole string is dictionary words ("correcthorsebatterystaple", "marble-lantern-echo-dolphin")
        val letters = v.filter { it in 'a'..'z' }
        val tokens = Regex("[a-z]+").findAll(v).map { it.value }.toList()
        val nonLetters = v.length - letters.length
        if (tokens.size >= 2 && tokens.joinToString("") == letters && nonLetters <= tokens.size) {
            val allWords = tokens.all { COMMON_WORDS.contains(it) }
            val allCommon = tokens.all { COMMON_PASSWORDS.contains(it) && it.length >= 4 }
            if (allWords || allCommon) {
                val perToken = if (allCommon) 2.5 else log10(600.0)
                out.add(Candidate(perToken * tokens.size + 1.0 + log10(tokens.size.toDouble())))
            }
        }

        // 4) one dictionary/common word followed by digits or symbols ("dragon1987", "letmein!!!")
        val wt = Regex("^([a-z]{4,})([^a-z]+)$").find(v)
        if (wt != null) {
            val word = wt.groupValues[1]
            val suffix = wt.groupValues[2]
            val isWord = COMMON_WORDS.contains(word) || COMMON_PASSWORDS.contains(word)
            if (isWord) {
                val suffixCost = bruteforceCost(suffix)
                // a word + a year / a few digits is a classic weak choice
                val cap = if (suffix.all { it in '0'..'9' } || suffixCost < 4.0) 2 else 4
                out.add(Candidate(4.0 + suffixCost, cap))
            }
        }

        // 5) mostly one repeated character ("aaaaaaaaaaaaaa", "...........")
        val reps = Regex("(.)\\1{2,}").findAll(v).toList()
        if (reps.sumOf { it.value.length } >= v.length * 0.8) {
            out.add(Candidate(1.0 + log10(maxOf(2.0, v.length.toDouble())), capScore = 2))
        }

        // 6) a small block repeated over and over ("abcabcabcabc123")
        for (blockLen in 1..4) {
            if (v.length < blockLen * 3) continue
            val block = v.take(blockLen)
            var j = 0
            var count = 0
            while (j + blockLen <= v.length && v.regionMatches(j, block, 0, blockLen)) {
                count++; j += blockLen
            }
            if (count >= 3) {
                val rest = v.substring(j)
                out.add(Candidate(2.0 + bruteforceCost(block) + bruteforceCost(rest) / 2, capScore = 2))
                break
            }
        }

        // 7) keyboard / alphabet runs ("qwerty...", "abcdef...")
        containsKeyboardFragment(v)?.let { frag ->
            out.add(Candidate(2.0 + log10(26.0) * (v.length - frag.length) / 2, capScore = 2))
        }

        // 8) long digit sequences ("123456")
        Regex("\\d{4,}").findAll(v).forEach { m ->
            val run = m.value
            if (isAscendingOrDescendingRun(run) || run.toSet().size == 1) {
                out.add(Candidate(2.0 + log10(10.0) * (v.length - run.length) / 2, capScore = 2))
            }
        }

        return if (out.isEmpty()) null else out
    }

    fun evaluate(pw: String): Result {
        if (pw.length < MIN_LEN) {
            return Result(0, "Very weak", listOf("Use at least $MIN_LEN characters."), 0.0)
        }
        if (pw.length > 128) {
            return Result(4, "Very strong", emptyList(), 40.0)
        }

        val norm = pw.lowercase()
        val symbolsOnly = deleetSymbols(norm)
        val filtered = norm.filter { it.isLetterOrDigit() }
        val variants = buildList {
            add(norm)
            add(norm.trim { !it.isLetterOrDigit() })     // decorated: "password1234!"
            add(symbolsOnly)
            add(skeletonDeleet(symbolsOnly))              // "dr4g0n" -> "dragon"
            add(skeletonDeleet(deleetSymbols(filtered)))  // "Passw0rd!1234" -> "password1234"
            add(deleetSymbols(filtered))
        }

        var best: Candidate? = null
        for (v in variants) {
            variantCandidates(v)?.forEach { c ->
                if (best == null || c.cost < best!!.cost) best = c
            }
        }

        val warnings = mutableListOf<String>()
        var guesses: Double
        var cap = 4
        if (best != null) {
            guesses = best!!.cost
            cap = best!!.capScore
            if (guesses < 8.0) {
                warnings.add("This looks like a common word, name or keyboard pattern - crackers try those first.")
            }
        } else {
            guesses = bruteforceCost(pw)
        }

        // long runs of the same character inside an otherwise random string
        val rep = Regex("(.)\\1{3,}").findAll(pw).sumOf { it.value.length - 3 }
        if (rep > 0) guesses -= log10(2.0) * rep
        guesses = guesses.coerceAtLeast(0.0)

        val base = when {
            guesses < 3 -> 0
            guesses < 6 -> 1
            guesses < 8 -> 2
            guesses < 11 -> 3
            else -> 4
        }
        val score = minOf(base, cap)
        val label = when (score) {
            0 -> "Very weak"
            1 -> "Weak"
            2 -> "Fair"
            3 -> "Strong"
            else -> "Very strong"
        }
        if (score < REQUIRED_SCORE && warnings.isEmpty()) {
            warnings.add("Too predictable: make it longer or use several unrelated random words.")
        }
        return Result(score, label, warnings, guesses)
    }

    /** The reason string shown when a master password is rejected. */
    fun rejectionReason(pw: String): String? {
        val r = evaluate(pw)
        return if (r.strongEnough) null
        else r.warnings.joinToString(" ").ifEmpty { "That password is too easy to guess." }
    }
}
