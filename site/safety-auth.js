/**
 * brave.new v1.0.0 Human Safety Numbers, CSPRNG Diceware Passphrase Generator,
 * Ed25519 Sender Signatures (PIVAULT-RECEIPT-V1 + ML-DSA-65 agile hook),
 * and Wire Proof Shannon Entropy Inspector.
 *
 * Wordlist: 8,192 (2^13) curated modern English words -> exact 13.0 bits/word
 * with zero modulo bias (u16 & 0x1fff).
 *   - 6-word Diceware passphrase = 78.0 bits CSPRNG entropy.
 *   - 6-word Human Safety Number = 78 bits of SHA3-256 fingerprint (voice-verifiable).
 *
 * Zero external dependencies. Runs identically in browsers and Node.js.
 */

const ENC = new TextEncoder();

// 8,192 (2^13) curated, everyday, voice-clear lowercase ASCII words (13.0 bits/word)
const WORD_LIST_RAW = "aback abacus abalone abase abate abbess abbey abbot abele abet abide abject abjure ablaze able ably aboard abode abound about above abroad abrupt absent absorb absurd abut abuzz abyss accede accent accept access accord accost accrue accuse accused acetic ache aching achy acid acidic acidly acme acorn acquit acre across actin acting action active actor actual acuity acumen adage adagio adapt added adder adduce adept adhere adipose adjoin adjust adman admin admire admit adobe adopt adore adorn adrift adroit adult adverb advert advice advise adze aegis aerate aerial aerie aero afar affair affect affine affirm affix afford affront afield afire aflame afloat afoot afore afresh after again agape agar agate aged agency agenda agent aghast agile aglow agog agony agora agree ahead ahoy aide ailing aiming airily airing airman airway airy aisle ajar akimbo akin alarm alas albeit albino album albumen alcove alder alert alexia alga algae alias alibi alien alight align alike alive alkali alkyd alkyl allay allege allele alley allied allies allot allow alloy allude allure ally almond almost alms aloe aloft alone along aloof aloud alpaca alpha alpine also altar alter alto alum alumna alumni always amass amaze amazed amber ambient ambit amble ambler amen amend amid amidst amine amino amiss amity amoeba amok among amount amour ampere ample amply amuck amulet amuse amused ananda anarchy anchor anemic anew angel angle angled angler angry angst anima animal anime animus anion anise ankh ankle anklet annal annex annoy annual annul anode anoint anole anorak anoxia answer antacid ante anthem anther anti antic antler anvil anyhow anyone anyway aorta aortic apace apart apathy apex aphid apiary apiece aping aplomb apnea apogee appall appeal appear append apple apply apraxia apron apse aptly aqua arable arbor arcade arcana arcane arch archer arches archly archon arcing arctic ardent ardor area areal arena argent argon argosy argot argue aria arid arise arisen armada armed armful arming armor armory armpit arms army arnica aroma arose around arrange arrant arras array arrest arris arrive arrow arroyo artery artful artist ascend ascent ascot aside asker askew asleep aspect aspen aspic aspire assay assent assert assess asset assign assist assume assure aster astern astral astray astute asylum ataxia atheism atlas atoll atom atomic atonal atone atop atopic atria atrial atrium attach attain attend attest attic attire attune auburn audio audit auger augury aunt auntie aura aural aureus auric author autism auto autumn avail avast avenge avenger avenue averse avert avian aviary avid avidly avoid avowal avowed await awake awaken award aware away awful awhile awning awoke awry axed axes axial axiom axion axis axle axon azalea azure babble babe babied baboon baby back backer backup bacon bade badge badger badly baffle bagel bagful bagged baggy bail bait baiter baize bake baked baker bakery baking balata balboa bald balder baldly bale balk balky ball ballad baller ballet ballot balm balmy balsa balsam bambino bamboo banal banana band bandit bandy bane bang bangle banish banjo bank banker banner bantam banter banyan banzai baobab barb barber bard bardo bare barely barer barge baring barium bark barker barley barn baron barony barred barrel barren barrow barter basal basalt base based basic basil basin basis bask basket basque bass basset basso baste batch bate bateau bated bath bathe bather bathos bathtub batik bating baton bats batt batten batter battle bauble baud bawl bayou bazaar beach beacon bead beady beagle beak beaker beam bean beanie bear beard bearer beau beauty beaux beaver bebop beck becket beckon become bedbug bedded bedlam bedpan beech beef beefy beeline been bees beet beetle befall befit before begat beget beggar begun behalf behave beheld behest behind behold beige being belay belfry belie belief bell belle bellow belly belong below belt beluga bench bend bendy benign benne bent berate bereft beret berg berm berry berth beryl beseech beset beside best bestow beta betel bethel betray better bettor bevel bevy beware beyond bezel bias biceps bicker bidder bide bidet biding bier bigger bight bigwig bijou bike bikini bilge bilk bill biller billet billow binary bind binder bing binge bingo biome biopsy bios biota biotic biotin biped bipod bipolar birch bird birder birdie birth bisect bishop bison bisque bistro bite biter biting bitten bitter blab black blade bladed blame blamed blanch bland blank blare blast blaze blazer bleach bleak bleary bleat bled bleed bleeder blend bless blest blight blimp blind blink blip bliss blithe blitz bloat blob bloc block blocky blonde bloom bloop blot blotch blouse blow blower blown blowup blue bluer bluff bluing bluish blunt blur blurb blurry blurt blush boar board boast boat boater boatman boba bobbed bobber bobbin bobble bobcat bocce bode bodega bodice bodied bodily boding bodkin body bogey boggle boggy bogie bogus boho boil boiler bold bolden boldly bolero boll bolt bonbon bond bone boned bong bongo bonk bonnet bonsai bonus bony boohoo book booker bookie boom boomer boon boor boost boot booth borax border bore boreal borer boric boring born borne boron borrow bosom boss bossy botany botch both bother bottle bottom bough bought boule bounce bound bounty bourbon bourse bout bovine bowed bower bowing bowl bowler bowman bowyer boxcar boxer boxing boxy boyish brace braced bract brag brain braise brake bran branch brand brandy brass brassy brat brave braver bravo brawl brawn brawny bray brazen breach bread breadth break bream breath bred breech breed breeze breezy breve brevet brew brewer briar bribe brick bridal bride bridge bridle brief brier brig bright brill brim brine bring brink briny brisk broad broaden brogan brogue broil broke broken broker bronco bronze brooch brood broody brook broom brow brown browse bruin brunch brunt brush brushy brut bubble bubbly buck bucket buckle bucolic buddy budge budget buff buffer buffet buggy bugle bugler build built bulb bulge bulk bulky bull bumble bummed bummer bump bumper bumpy bunch bund bundle bungee bungle bunion bunk bunker bunny bunt buoy burble burden bureau burg burglar burgle burial buried burin burka burlap burly burn burner burnet burnt burr burrow bursa bursar burst bury bush bushel bushy busied busily busk busker buss bust buster bustle busy butane butch butler butyl buxom buyer buzz buzzer bygone bylaw bypass byway byword cabal cabana cabby cabin cable cabled cacao cache cachet cackle cacti caddie caddy cadet cadre caftan cage caged cagey caiman cairn cajole cake caldron calf calico caliph call caller callow callus calm calmer calmly calve calyx camber came camel cameo camera camp camper campo campus canal canard canary cancan cancel candid candle candor candy cane canid canine canker canna canned canner cannon canny canoe canon canopy canteen canter canto canton cantor canvas canyon cape caped caper capon capote capped capper capsid captor carafe carat carbon card carder care careen career caress caret carful cargo caribou caries carina carnal carob carol carom carp carpal carpel carpet carrel carry cart cartel carton carve carvel carver casbah case cased casein casing casino cask cassia cassis cast caste caster castle castor casual catch catchy cater cation catkin catlike catnip cattle catty caucus caught caul causal cause causer cave caveat cavern caviar cavil caving cavity cavort cayman cease cedar cede celery celiac cell cella cellar cello cement censer censor census cent center cereal cerise cerium cesium cession chafe chaff chai chain chair chaise chakra chalet chalk chalky champ chance chancy change chant chaos chap chapel char chard charge charm chart charter chase chaser chasm chaste chat chatty chaw cheap check cheek cheeky cheep cheer cheery cheese cheesy chef chela cherry cherub chess chest chesty chew chewer chewy chia chic chichi chick chide chief chiffon child chili chill chilly chime chin chine chino chintz chip chiral chirp chirpy chisel chit chitin chive chock choice choir cholla chomp choose choosy chop choppy choral chord chore chorus chose chosen chow chroma chrome chub chubby chuck chug chum chummy chunk chunky church churn chute cicada cicely cider cilia cilium cinch cinder cinema cinque cipher circle circuit circus cirque cirrus cite citied citric citron citrus city civet civic civil clack clad claim clam clammy clamor clamp clan clang clank clap claque claret clary clasp class classy clause clave claw clay clean cleanup clear cleat cleave clef cleft clench clergy cleric clerk clever cliche click client cliff climax climb clime clinal clinch cline cling clingy clinic clink clip clique cloaca cloak cloche clock clod clog clone close closed closet clot cloth clothe cloud cloudy clout clove cloven clover clown club clubby cluck clue clump clumpy clumsy clung clunk clutch coach coal coast coaster coat coax cobalt cobble cobra cobweb coccyx coco cocoa cocoon coda coddle code coder codex codify codon coed coerce coffee coffer cogent cognac cohere coho cohort cohosh coif coil coin coiner coir coke cola cold colder coldly colic collar college collet collie colon colony color colt colter column comb combat comber come comedy comely comer comet comfy comic coming comity comma commit common compare compel comply conch concha concur condemn condor cone coned conga congee conger conic conk console consul contra conus convex convey convoy cook cooker cool cooler coolly coop coot cope copied copier coping copped copper coppery copra copse copy coral corbel cord cordon core cored corgi coring cork corker corm corn cornea cornel corner cornet corona corps corpus corral corset cortex cosine cosmic cosmos cost costal costar costly coterie cotton couch cougar cough could count county coup coupe couple coupon course court cousin cove coved cover covert covet covey coward cowboy cower cowl cowpox cowrie coyly coyote cozier cozily cozy crab crabber cradle craft crafty crag craggy crake cram cramp crane crank cranky cranny crass crate crater cravat crave craven craver craw crawl crayon craze crazed creak creaky cream creamy crease create credit creed creel creole crepe crept cress crest crew crib crick cried crier crimp cringe crises crisis crisp crispy critic croak croaky crock crocus crone crony crook croon crooner crop cross crosse crouch croup crow crowd crown cruces crude cruise crunch crus crush crust crusty crutch crux crying crypt cubby cube cubic cubism cubist cubit cuboid cuckoo cuddle cuddly cudgel cuff cuisine cull cult cultus culver cumin cupful cupola cupped curare curate curb curd curdle cure curfew curing curio curium curl curler curly curry cursor curt curtesy curtly curtsy curve curved curvy cushy cusp cuss custom cute cutely cutie cutler cutlet cutoff cutout cutter cyan cycle cyclic cygnet cymbal cynic czar dabble dace dada daddy dado daffy daft dagger daikon daily dainty dairy dais daisy dale dally dalton damage damask dame damp dampen damper damsel dance dancer dander dandy dang dangle dapper dapple dare daring dark darken darkly darling darn dart darter data date dater dating dative datum daub daube dauber daunt dawdle dawn days daze dazed dazzle deacon deaf deafen deal dealer dealt dean dear dearie dearly dearth debar debase debate debit debris debt debtor debunk debut decade decal decamp decant deceit decent decide decile deck decker decode decoy decree decry deduce deduct deed deem deep deepen deeply deer deface defame defeat defect defend defense defer define deform defray deft deftly defuse defy degas degree deign deism deist deity delay delete delft dell delta delude deluge deluxe delve demand demean demise demos demote demure dengue denial denier denim denote dense dent dental dentin dentist deny depart depend depict deploy deport depose depot depth deputy derail derby deride derive dermal dermis desert design desire desist desk despot detach detail detain detect deter detour deuce develop device devise devoid devote devour devout dewy dharma diadem dial diaper diary diatom dibble dibs dice dicing dictum diesel diet dieter differ digest digger digit digs dilate dilated dill dilly dilute dimly dimmed dimmer dimple dine diner ding dinghy dingo dingy dining dinner dint diode dipole dipped dipper dire direct direly dirge dirk dirt dirty disarm disbar disc discus dish disjoin disk dismay disown dispel distal disuse ditch dither ditto ditty diva divan dive diver divert divest divide divine diviner diving divot divvy dizzy doable docent docile dock docket doctor dodder dodge dodger dodgy dodo doer does doff dogged doggy dogma dogs doily doing dole doll dollar dollop dolly dolman dolmen domain dome domino donate done donkey donor doodle door dopa dopey dorado dorm dormer dorsal dory dosa dosage dose dotage dote doted doting dotted double doubly doubt dough doughy dour douse dove dovish dowel dower down downer downy dowry dowse doze dozed dozen dozer drab drachma draft drafty drag draggy dragon drain drake dram drama drank draw drawer drawl drawn dream dreamt dreamy dreary dredge dregs drench dress dressy drew dried drier driest drift drill drink drip drippy drive drivel driven driver droit droll drolly drone droop droopy drop drought drove drover drowsy drudge druse dryas drying dryly dual dubs ducal ducat duck ducker duct duel duet duffel duke dulcet dull duller dully duly dummy dump dumper dumpy dunce dune dunk dunker dupe duper duplex duress durian during dusk dusky dust duster dusty duty duvet dwarf dwell dwelt dyadic dyeing dyer dying dynamo dynasty dyne each eager eagle eaglet eared earful earing earl early earn earner earth earthy earwax earwig ease easel easer easier easily easing east easy eaten eater eatery eating eats eave ebony echo eclair ecru eczema eddy edema edge edged edger edgy edible edict edit edition editor eerie eerily efface effect effete effigy effort eggnog eggy egoism egoist egress egret eight eighth eighty either eject eking eland elapse elated elbow elder eldest elect elegy eleven elfin elicit elide elite elixir elope else elude elves elvish embalm embargo embark embed ember emblem embody emboss embryo emcee emerge emery emit emote empire employ empty enable enact enamel encase enclave encode encore endear ended ending endive endow endure enemy energy enfold engage engram engulf enigma enjoin enjoy enlist enmesh enmity ennui enough enrich enroll ensign ensue ensure entail enter entice entire entity entomb entrant entrap entree entry envied envoy enzyme epic epoch eponym equal equate equine equip equity erase erased eraser erect ergot ermine erode eroded erosion errand errant errata erring error ersatz erupt escape eschew escort escrow espy essay estate esteem ester etch ethane ether ethic ethnic ethos ethyl euchre eulogy eunuch eureka evade evader even evenly event ever evert every evict evoke evolve exact exalt exam exceed excel except excerpt excess excise excite excuse exempt exert exhale exhort exhume exile exist exit exodus exon exotic expand expect expel expend expert expire expiry export expose extant extend extent extol extort extra extract exude exult eyed eyeful eyelet eyelid eying eyrie fable fabled fabric facade face faced facet facial facile facing fact factor fade faded fader fading faerie fail faint fair fairer fairly fairy faith fake faker fakery falcon fall fallen faller fallow false falter fame family famine famous fanatic fancy fandom fang farce fare farina faring farm farmer farrow fascia fast fasten faster fatal fate fated father fathom fatten fatter fatty faucet fault faulty faun faunal favor fawn faze fealty feast feat fecund feeble feebly feed feeder feel feeler feign feint feisty feline fell fellow felt female femur fence fencer fencing fend fender fennec fennel feral fern ferret ferric ferry fervid fervor fescue fess fest fester fetal fetch fetter feud feudal fever fiasco fiat fibber fiber fibril fibrin fibula fiche fickle fiddle fidget field fierce fiery fiesta fife fifer fifth fifty figure filbert file filer filet filial filing fill filler fillet fillip filly film filmic filmy filter final finale finch find finder fine finely finer finery finger finial fining finish finite finned fiord fire fired firing firm firman firmer firmly first fiscal fish fisher fishy fist fitful fitted fitter five fiver fixable fixate fixed fixer fixing fixity fizz fizzle fizzy flabby flack flag flail flair flak flake flaky flam flame flan flange flank flap flare flask flat flatly flaunt flavin flavor flaw flax flaxen flay flea fleck fled fledge flee fleece fleecy fleet flesh fleshy fletch fleury flew flex flexor flick flier flight flimsy flinch fling flint flinty flip flirt flirty flit float floaty flock floe flood floor flop floppy flora floral floret florid flory floss flour floury flout flow flower flown flue fluency fluent fluff fluffy fluid fluke fluky flume flung flunk flunky flurry flush flute fluted flux flyer flying foal foam foamy focal focus fodder foehn fogged foggy foible foil foist fold folder folio folk folksy folky follow folly foment fond fondle fondly fondue font food fool foot footer footy fora foray forbid force forced ford fore foreign forest forge forged forger forget forgo forgot fork form formal format former fort forte forth fortis forty fossil foster fought found fount four fourth fovea fowl foxy foyer fracas frack fragile frail frame framed framer franc frank frappe fray free freed freely freer freeze frenzy fresco fresh fret friar friary fried friend frieze fright frigid frill frilly fringe frisk frisky frizz frizzy frock frog frogged frolic from frond front frost frosty frown froze frozen frugal fruit fruity fryer fudge fuel fugal fugue full fuller fully fumble fume fuming fund fungal fungi fungus funk funky funnel funny furor furred furrow furry fuse fused fusion fuss fussy futile future fuzz fuzzy gabby gable gadfly gadget gaff gaffe gaffer gage gaggle gaiety gaily gain gainer gait gaiter gala galant galaxy gale galea galena gall galley gallon gallop gallows galore galosh gamba gambit gamble gambol game gamely gamete gaming gamma gammon gamut gamy gander gang gangly gangue gannet gantry gape gaping garb garble garden gargle garish garlic garner garnet garret garter gasbag gasket gaskin gasp gasser gate gated gather gating gator gauche gaudy gauge gaunt gauze gauzy gave gavel gawk gawky gaze gazebo gazer gazing gear gecko geek geese geisha gender gene genera generic genial genie genii genius genome genre gent gentle gently gentry genus geode gerbil germ gerund gesso getter getup gewgaw geyser ghee giant gibbon giddy gift giggle giggly gild gilder gill gilt gimbal gimlet gimp gird girder girdle girl girlie girly giro girt girth gist give given giver giving glacial glad glade gladly glam glance gland glare glass glassy glaze glazed glazer gleam glean glee glen glial glib glibly glide glider glint gloat global globe glom gloom gloomy glop glory gloss glossy glove glow glower glue glued gluey glum glumly glut gluteal gluten glycol glyph gnat gnaw gneiss gnome gnomic gnosis goad goal goalie goat goatee gobble goblet goby godly godson godwit goer goes goggle going goiter gold golden golem golf golfer golly gonad gone goner gong good goodly goof goofy googol goon goose gopher gorge gorged goring gorse gory gosh gospel gossip gotten gouge gourd govern gown grab grace gracile grad grade grader graft graham grail grain grainy gram grand grange granny grant graph grappa grasp grass grassy grate gratis grave gravel graven graver gravy gray graze grazer grease greaser greasy great greave grebe green greet grew grid grieve grift grill grille grin grinch grind grip gripe grist grit gritty groat grocer grog groggy groom groove grope gross grossly grouch ground group grouse grout grove grovel grow grower growl grown growth grub grubby grudge gruel gruff grunt guan guano guard guava guess guest guffaw guide guild guile guilt guilty guise guitar gulch gulden gulf gull gullet gully gulp gumbo gummed gummy gunk gunner gunny guppy gurgle guru gush gusher gushy gusset gust gusto gusty gutter guzzle gypsum gyre gyro habit hack hacker hackle hacksaw hade haft haggis haggle hail hair hairdo hairy hake halal half hall hallow halo halt halter halve halved hamate hame hamlet hammer hamper hand handle handout handy hangar hanker hanky happen happy haptic harbor hard harden harder hardly hardy hare hark harm harp harrow hart hassle haste hasten hasty hatch hatred hatted hatter haul haulage hauler haunch haunt have haven havoc hawk hawker hazard haze hazel hazily hazing hazy head header heady heal healer health heap hear hearer heart hearth hearty heat heater heath heathy heave heaven heavy heck heckle hectic hector hedge heed heel heft hefty heifer height heir helicon helium helix helm helmet help helper hemp hence henna herald herb herbal herd herder here hereby herein hereof heresy hermit hero heroic heron hers hertz hewn heyday hiatus hiccup hidden hide hider high higher highly hike hiker hill hilly hilt hind hinder hinge hint hipped hippo hippy hire hired hirer hiss hitch hitter hive hoard hoax hoaxer hobble hobby hobo hock hockey hogan hogged hoist hokey hold holder holdup hole holiday holing holler hollow holly holt holy homage home homely homey homily hominy honcho hone honest honey honk honor hooch hood hoodie hoodoo hoof hook hookah hookup hooky hoop hoopla hoot hope hoped hoper hopped hopper hoppy horde horn hornet horrid horse horsy hose hosed host hostel hotbed hotel hotly hotter hound hour hourly house houser hove hovel hover howl howler hubbub huddle hued huff huffy huge hugely hugger hula hulk hull human humane humanly humble humbly humbug humid hummer humor hump humph humus hunch hung hunger hungry hunk hunker hunky hunt hurdle hurl hurler hurrah hurry hurst hurt hurtle hush husk husky hustle hutch hybrid hydro hymn hymnal hyoid hyper hypha hyphen hypo hyrax hyssop iambic ibex ibis icebox icecap iced iceman icicle icily icing icon iconic idea ideal idiocy idiom idle idler idly idol idyllic igloo ignite ignore iguana ilex ilia iliac ilium illy image imager imago imbed imbue immune impact impair impala impart impede impel impish implant imply import impose impost impugn impute inane inborn inbred inch incite income incur indeed indent index indict indigo indium indoor induce induct inept ineptly inert infamy infant infect infer infest infill infirm infix inflow influx inform infra infuse ingest ingot inhale injure injury inker inks inkwell inky inlaid inland inlay inlet inmate inmost innate inner inning input inroad inrush inseam insect insert inset inside insist insole instep insult insure intact intake intend intent inter intern into intone intrude intuit inured invent invert invest invite invoke inward iodide iodine ionic ionize iota irate iris iron irony island isle islet isobar isomer isopod issue issuer itch itchy item itself ivory jabbed jabber jack jacket jade jaded jagged jaggy jaguar jamb jammer jangle jangly jargon jasmine jasper jaunt jaunty jawed jazz jazzy jean jeer jell jelly jersey jest jester jetsam jetted jetty jewel jibber jibe jicama jiffy jiggle jiggly jimmy jingle jinn jinni jinx jitter jive jock jockey jogger join joiner joint joist jojoba joke joker jolly jolt joss jostle joule joust jovial jowl jowly joyful joyous judge judo juggle juggler juice juicy juju jujube julep jumble jumbo jump jumper jumpy jungle junior junk junket junta jurist juror jury just justly justo jute kabuki kakapo kale kana kaolin kappa kaput karate karma karmic kava kayak kazoo kebab keel keen keener keenly keep keeper kefir kelp kelvin kemp kenaf kennel keno kept kernel ketch ketone kettle kewpie keyed khaki khan kibble kibitz kidder kiddy kidney kiln kilo kilt kilter kimono kinase kind kindle kindly kindred king kingly kiosk kipper kismet kiss kisser kite kitten kitty kiva kiwi klaxon knack knead knee kneed kneel knelt knew knight knit knob knobby knock knoll knot knotty know knower known koala kohl kola kosher kowtow kraken kraut krona kroon kudos kudu kudzu kurgan label labor lace laced lacing lack lackey lactate lactic lacuna lacy ladder laddie laden ladies lady lager lagged lagoon laid lain lair laity lake lama lamb lambda lame lamely lament lamp lance lanced lancer lancet land lander lane langur lanky lapel lapped lapse lapsed larch lard larder lardon large largo lariat lark larynx laser lasso last lastly latch late lateen lately latent later latest latex lath lathe lather latter lattice laud laugh launch laurel lava lavish lawful lawman lawn lawyer laxity layer laying layman layoff layout laze lazily lazuli lazy leach lead leaden leader leaf leafy league leak leaker leaky lean leaner leant leap leapt learn learnt lease least leave leaved leaven leaver lector ledge ledger leek leer leery lees leeway left legacy legal legally legate legato legend legged leggy legion legume lemon lemony lemur lend lender length lens lent lentil lepton less lessee lessen lesser lesson lessor lest lethal letter levee level lever levity levy liable libel liber libido lice lichen licit lick licker lidded lido lied liege lien lieu life lifer lift lifter light lighten lignin like likely liken liking lilac lilt lily limb limber limbo lime liming limit limo limp limpet limpid limply linage linden line lineal linear lined liner linger lingo lining link linker lint lintel lion lipped liquid liquor lira lire lisp list listen lister litany litchi lite liter lithe litho litmus litter little live lived lively liven liver livery livid living lizard llama llano loach load loader loaf loafer loam loamy loan loaner lobby lobe lobed lobo lobster local locale locate loci lock locker locket lockup locus locust lode lodge lodged lodger loess loft lofty loge logged logger loggia logic logo loin loiter lone lonely long longer loofah look looker lookup loom loon looney loony loop looper loopy loose loosen looser loot looter lope lord lordly lore loris lose losing loss lost lotion lots lotto lotus loud louden loudly lounge loupe louse lousy lovage love lovely lover loving lower lowery lowly loyal loyally lubber lube lucid luck lucky lucre luff luge lugged lull lumbar lumber lump lumpy lunacy lunar lunch lune lung lunge lupine lupus lurch lure lurid lurk lurker lush lusher lushly lute luxe luxury lying lymph lynx lyre lyric lysine lysis macaw mace macro macron macula madam madcap madden madder made madly madman magenta magi magic magma magnet magnum magpie maguey mahout maid maiden mail mailer main mainly major make maker making mako malady male malign mall mallee mallet mallow malt malty mamba mambo mamma mammal mammon mana manage mandate mane maned manga mange mangle mango mangy mani mania manioc manly manna manner manor manse manta mantel mantis mantle mantra mantua manual many maple mapper maraca marble march mare marina marine mark marker market markka markup marl marlin marmot maroon marrow marry marsh marshy mart marten martyr marvel masa mascara mascot masjid mask mason masque mass massif mast master mastic match mate math matin mating matrix matron matte matted matter matti mature matzo maul mauve maxim maxima maya maybe mayday mayhem mayor maze mead meadow meager meal mealy mean meaner meanly meant measly meat meaty medal meddle meddler media medial median medic medico medium medlar medley meek meekly meet meld mellow melody melon melt melter member memo memoir memory menace mend menial menses mental mentor menu mercy mere merely merge merger merit merman merry mesa mesh mesic meson mess messer messy meta metal mete meteor meter metope metric mettle mezzo miasma mica mice micro microbe micron midday midden middle midge midget midst midway might mighty mihrab mikado mild milder mildew mildly mile miler milieu milk milky mill millet milt mime mimic mince mincer mind minder mine miner mingle minim minima minimum mining minion mink minnow minor mint minter minty minuet minus minute minx minyan mire mirror mirth miscue miser misery misfit mishap misled miss missal missy mist mister misty misuse mite miter mitral mitre mitt mitten mixed mixer moat mobster mocha modal mode model modern modest modify modish module mohair mohel moist mojo moksha molar mole moline molt molten moly moment mommy monad money monger monism monk monkey mono month mooch mood moody mooing moon moonlit moor moose moot mope moping moral morale morass moray more morel morgen morose morph morsel mortal mortar mosaic mosey mosque moss mossy most mostly mote motel moth mother motif motile motion motive motley motor motte motto moulin mound mount mouse mouser mousse mousy mouth mouthy mouton move mover movie moving mower mowing mown much muck mucky mucosa mucous muddle muddy muff muffin muffle mufti mugger muggy mulch mule mull mullah muller mullet mumble mummy mumps munch mungo mural murk murky murmur muscat muscle muscly muse mused museum mush musher mushy music musical musing musk musket musky muslin muss mussel must muster musty mutant mutate mute mutely mutiny mutt mutter mutton mutual muzzle myelin myna myopia myopic myosin myriad myrrh myself mystic myth nadir nail naive name namely namer naming nana nanny nape napkin napped nares narrow nary nasal nasty natal natch nation native natter nattily nature naught naval nave navel navy nawab near nearby nearly neat neaten neath neatly nebula neck nectar need needle needy negate negus neigh neon nephew nerve nervy nest nester nestle nether netted netter nettle neural neuron neuter never newel newish newly news newsman newt newton next nexus niacin nibble nibs nice nicely nicety niche nick nickel niece nifty nigh night nimble nimbly nimbus nine ninety ninny ninth nippy nitric nitro nitty nixie nizam noble nobly nobody nock nodal node nodule noir noise noisy nomad nome none nonfat noodle nook noon noonday noose nopal norm normal north nose nosed nosing nosy notary notate notch note noted notice notify notion nougat nought noun nous nova novel novena novice nozzle nuance nubby nuclei nudge nudism nudist nudity nugget null numb number numbly nuncio nurse nutmeg nutria nutty nuzzle nylon nymph oafish oaken oaky oases oasis oath oatmeal obese obey obit object oblate oblige oblong oboe oboist obsess obtain obtuse occult occupy occur ocean ocelot ocher octane octave octet octopi ocular oculus oddity oddly odds odium odor offend offer office offing offset often ogle ogre oiled oiler oilman oily okra older oldie oldish oleo olio olive omega omelet omen omicron omit once onion oniony only onrush onset onside onto onus onward onyx oolong oozy opal opaque open opener openly opera opine oppose optic option opus oracle oral orally orang orange oration orator orbit orchid ordain ordeal order organ oriel orient oriole ormolu ornate ornery orphan orrery osprey other otitis otter ouch ought ounce ours oust ouster outage outbid outbox outcry outdo outed outer outfit outgrow outing outlaw outlay outlet output outrun outset outwit oval ovary oven over overdo overdue overly overt ovoid owing owlish owner oxbow oxen oxide oxtail oxygen oyster ozone pace paced pacer pacify pack packer packet pact paddle paddy padlock paean pagan page pager pagoda pail pair pajama pakeha palace palate pale paled paler pall pallet pallid pallor palm palsy paltry pampas pamper panda pander pane panel pang pansy pant pantry papa papacy papal papaya paper papery papyri parade paradox parang parcel pardon pare parent pariah paring parish parity park parka parlay parley parlor parody parole parr parry parson part parter partly party pass passer past paste pastel pastime pastor pastry pasty patch patchy patent pater path pathos patina patio patois patria patrol patron patten patter patty paunch pauper pause pave paver paving pawing pawn payday payed payee payer paying payoff peace peach peachy peak peal peanut pear pearl pearly peat peaty pebble pebbly pecan peck pectin pedal pedant peddle peek peel peeler peen peep peeper peer peeve peewee pegged pellet pelt pelvic pelvis penal pence pencil pendant penny penury peon peony people peplum pepper peptic perch peri peril period perish perjury perk perky perm permit person pert peruse peseta pesky peso pest pester pestle petal petard petit petite petted petter petty pewter peyote phage phase phenol phobic phoebe phone phonic phono phony photo photon phrase phyla phylum physic piano piazza pica pick pickax picker picket pickle pickup picky picnic picot piece piecing pied pier pierce piety piezo pigeon piggy piglet pigpen pigsty pika pike pile piled pilfer piling pill pillar pillow pilot pincer pinch pine pineal pined piney ping pining pinion pink pinker pinkie pinky pinned pint pinto pinyon pious pipe piped piper piping pipkin pippin piquant pique piquet piracy pirate pistil piston pita pitch pitchy pith pithy pitman pitted pity pivot pixie pizza place placer placid plaice plaid plain plaint plait plan planar plane planer planet plank plant plaque plasma plat plate platen plater play playboy player plaza plea plead please pleat plebe pled pledge plenty plenum plexus pliant plied pliers plies plight plinth plod plop plot plover plow ploy pluck plucky plug plum plumb plume plummy plump plunge plunk plural plus plush plying plywood pneuma poach pocket podium poem poet poetic poetry point pointy poise poised poke poked poker poking polar polder pole police policy polio polis polish polite polity polka poll pollen polo polyp pomace pomade pomelo pommel pomp poncho pond ponder pong pontes pony poodle poof pool poor poorly pope popish poplar poplin popper poppet poppy porch pore pored porgy poring pork porker porky porous port portage portal porter portly pose poseur posh posing posit possum post postal poster posy potato potent potion potted potter potty pouch pounce pound pounder pour pout pouty powder power powwow praise prance prank prat prater prawn praxis pray prayer preach precut preen prefer prefix prelim premise prep prepay preset press presto pretty prewar prey price priced prick pride pried priest prim primal prime primer primly primp prince print prion prior priory prism prissy privacy privet privy prize prob probe prober prod prof profit proline prolix prompt prone prong pronto proof prop proper prose prove proved proven prow prowl proxy prude prudent prune pruner prying psalm pseudo psych psyche public puce puck pucker puddle pudge pudgy puff puffer puffin puffy pukka puli pull puller pulley pulp pulpit pulpy pulse puma pumice pummel pump pumper pundit punish punk punt punter puny pupa pupil puppet puppy purdah pure purely purer purge purify purism purist purity purple purr purse pursed purser pursue purvey push pusher pushpin putt putter putty puzzle pylon pyre pyrite python quack quad quaff quagga quahog quail quaint quake qualm quant quanta quark quarry quart quartz quasi quaver quay queasy queen queer quell quench quern query quest queue quick quiet quill quilt quilter quince quinoa quint quip quire quirk quirky quit quite quiver quiz quod quota quote rabbi rabbit rabble rabid race racer racial racing racism rack racket racy radar radial radian radii radio radish radium radius radon raffia raffle raft rafter raga ragged raglan ragtag rail rain rainy raise raised raiser raisin raja rajah rake raker raking rakish rally ramble ramp rampant ramrod ranch random rang range rank ranker rankle ransom rant rapid rapier rapist rappel rapper rapt raptly raptor rare rarely rarity rasa rascal rasp raspy raster rate rated rather ratify rating ratio ration rattan rattle ratty ravage rave raven raver ravine raving rayed rayon raze razor razz reach react read reader ready real realism really realm realty reap reaper rear rearm reason reaver rebar rebate rebid rebook reborn rebuff rebuke rebus rebut recall recant recap recast recede recent recess recipe recite reckon recode recoil recon record recoup recruit recto rector recur recuse recut redact redbud redden redder reddy rede redeem redid redo redone redox redraw reduce redux reed reeder reedy reef reel refer refill refine refit reflect reflex reflow reflux reform refuel refuge refund refuse refute regain regal regale regard regent regime region regret regrow rehear reheat reign rein reject rejoin relate related relax relay relent relic relict relief relish relive reload rely remade remain remake remand remap remark remedy remind remiss remit remix remote remove renal rename render renege renew rennet renown rent rental renter reopen repair repast repay repeal repeat repel repent replay replica reply report repose repost repot repute rerun resale rescan rescue reseda resell resend resent reset reside resign resin resist resize resort rest restart result resume retail retain retake retell retest retina retire retold retook retool retort retry retune return reunite reuse revamp reveal revel reverb revere revers revert review revise revive revoke revolt revue reward rewind reword rework rhino rhumba rhyme rhythm rial ribald ribbed ribbon ribose rice rich riches richly ricin rictus ridden riddle riddler ride rider ridge ridged riding rife riff riffle rifle rift rigger right righty rigid rigor rile rill rime rind ring ringer rink rinse riot rioter ripe ripen riper ripper ripple rise risen riser rising risk risky rite ritual ritzy rival rive riven river rivet riyal road roam roan roar roast robber robe robin robot robust rock rocker rocket rocky rococo rode rodeo rogue roguish roil role roll roller romp romper ronde rondo rood roof roofer rook rookie room roomer roomy roost root rooter rope roper roping ropy roque rosary rose rosier rosin roster rosy rouge rough roughy round rouse rouser roust route router rove rover roving rowdy rowed rower rowing royal royalty rubato rubbed rubber rubble ruble rubric ruby ruck ruckus rudder ruddy rude rudely rueful ruff ruffle rufous rugged ruin rule ruler ruling rune rung runic runner runny runoff runout runt runway rupee rupiah rural ruse rush rusher rusk russet rust rustic rustle rusty rutile saber sable sabot sachet sack sacra sacral sacred sadden saddle sadhu sadism sadly safari safe safely safety saga sage sagely saggy sago sahib said sail sailer sailor saint sake salad salary sale saline saliva sallow sally salmon salon saloon salt salta saltier salty salute salve salvo salvor saman samba same sample sand sandal sander sandy sane sanely sang sangha sanity sank sans sapper sappy sari sark sarong sass sassy sate sateen satin satiny satire satiric satrap sauce saucer saucy sauna savant save saved saver saving savior savor savory savoy savvy sawed sawing sawn sayer sayid saying scad scalar scald scale scaled scalp scaly scam scan scant scanty scar scarab scarce scare scarf scarp scary scene scenery scenic scent scheme schism schist school schuss sclera scoff sconce scone scoop scoot scope scorch score scored scorer scotch scoter scour scout scow scowl scram scrawl scream scree screed screen screw screwy scribe scrim scrimp scrip script scroll scrub scruff scud scuff scuffle scull sculpt scurry scythe seal sealer seam seaman seance sear search season seat seater seaway sebum secant secede second secret sect sector secure sedan sedate seduce sedum seed seeder seedy seeing seek seeker seem seemly seen seep seer seesaw seethe segue seine seize seldom select self sell sella seller selva semi seminal senate send sender senile senior senna sense sensed sensor sent sentry sepal sepia septa septal septet septum sequel sequin sera seraph sere serene serf serge serial series serif serine sermon serous serval serve server sesame seton settee setter settle setup seven sever severe sewed sewer sewing sewn shabby shack shad shade shader shadow shadowy shady shaft shag shaggy shah shake shaken shaker shaky shale shall sham shamal shaman shame shank shanty shape shaped shaper shard share sharer shark sharp shave shaved shaven shaver shawl sheaf shear sheath sheave shed sheen sheep sheer sheet sheik shekel shelf shelve sherif sherry shied shield shies shift shifty shill shim shimmy shin shindig shine shiner shiny ship shire shirk shirt shiv shiver shoal shock shod shoddy shoe shogun shone shoo shook shop shore shored shorn short shot should shout shove shovel show shower shown showy shrank shred shrewd shriek shrike shrill shrimp shrine shrink shroud shrub shrug shrunk shuck shun shunt shush shut shutoff shyer shyly side sided siding sidle sienna sierra siesta sieve sift sifter sigh sight sigma sign signal signee signer signet silage silent silica silk silken silky sill silly silo silt silty silvan silver simian simile simmer simple simply since sine sinew sing singe singer single singly sink sinker sinuous sinus siphon sipper sire siren sisal sissy sister sitar site sitter situs sixth sixty size sized sizer sizing sizzle skate skater skeet skein sketch skew skewer skid skied skier skies skiff skiing skim skimp skimpy skin skinny skip skirt skit skua skulk skyway slab slack slag slain slake slam slander slang slant slat slate slaw slay sleazy sled sledge sleek sleep sleepy sleet sleeve sleigh slept sleuth slew slice sliced slicer slick slid slide slider slight slim slimy sling slink slinky slip slit sliver sloe slog slogan sloop slop slope sloppy slosh slot slouch slough slow slowly sludgy slug slugger sluice slum slump slung slunk slur slurp slurry slush slushy slyly smack small smarmy smart smarty smear smeary smell smelly smelt smile smiler smirk smirky smite smith smithy smog smoky smooch smooth smudge smudgy smug snack snag snail snake snaky snap snappy snare snark snarl snarly snatch sneak sneaky sneer sneeze sneezy snide sniff sniffy snip snipe snippet snippy snitch snood snook snoop snooty snore snorer snort snout snow snowy snub snuck snuff snuffy snug soak soaker soap soapy soar sober soccer social sock socket soda sodden sodium sofa soffit soft soften softly softy soggy soho soil solace solar sold solder sole solely solemn solid solo solute solve solver soma somber some someone sonar sonata song sonic sonnet sons soon sooner soot soothe sooty soppy sordid sore sorely sorrel sorry sort sorter sortie sought soul sound soup soupy sour source sourly south sower sowing sown soya space spaced spacer spade spall spam span spar spare spark sparky spasm spat spate spatial spawn spay speak spear spec specie speck sped speech speed speedy spell spelt spend spent spew sphere sphinx spica spice spiced spicer spicy spider spied spiel spiff spigot spike spiked spiky spill spilt spin spinal spine spiny spiral spire spired spirit splat splay spleen splice spline splint split splurge spoil spoilt spoke spoken sponge spongy spoof spook spooky spool spoon spore sport sporty spot spotty spouse spout sprain sprang sprawl spray spread spree sprig spring sprint sprite sprout spruce sprung spry spud spun spunk spunky spur spurge spurn spurt sputum squab squad squall square squat squawk squeak squeal squib squid squint squire squirm squirt squish stack stacker stadia staff stag stage stager staid stain stair stake stale stall stamen stamp stance stanch stand stank stanza staple star starch stare stark starry start starve stasis state stated static statism statue status stave stay stayer stead steady steak steam steamy steed steel steely steep steer stein stela stelae stele stem stench stent step steppe stereo stern stet stevia stew stick sticker sticky stiff stifle stigma stile still stilt sting stingy stint stir stitch stoat stock stocky stodgy stoic stoke stoker stole stolen stolid stomp stone stoned stony stood stooge stool stoop stop stope store storer stork storm stormy story stout stove stover stow strain strait strake strand strap strata stratus straw stray streak stream street stress strew strewn strict stride strife strike string strip stripy strive strode stroll strong strop stroud strove struck strung strut stub stubby stucco stuck stud studio study stuff stuffy stump stumpy stun stung stunk stunt stupa stupor style styler styling stylus stymie suave subdue sublet submit subsea subset subtle subtly suburb subway succeed succor such sudden suds sudsy suede suet suffer suffix sugar sugary suing suit suite suitor sulfa sulk sulky sullen sully sultan sultry sumac summed summer summit summon sumner sundae sunder sundry sung sunk sunken sunlit sunny sunset sunspot sunup super superb supine supper supple supply sure surely surety surf surfer surge surly surtax survey sutra suture svelte swab swag swam swamp swampy swan swap swarm swat swatch swath swathe sway swear sweet sweetie swell swept swerve swift swig swill swim swing swingy swipe swirl swirly swish swishy swivel swoon swoop swoosh sword swore sworn swum swung symbol sync synod syntax syrup syrupy system tabard tabby tabla table tabled tablet taboo tacit tacitly tack tackle tacky tact tactic taffy tagged taiga tail tailor taint taipan take taken taker takin taking talc talcum tale talent talk talker talkie tall taller tallow tally talon talus tamale tame tamely tamer tamp tamper tampon tandem tang tanga tangle tango tangy tank tanka tanker tanned tanner tannic tannin tapa tape taper tapia tapir tapper taps tardy target tariff tarn taro tarp tarpan tarpon tarred tarry tars tarsus tart tartan tartar tartly task tassel taste tasted taster tasty tattle tattoo tatty taught taupe taut tautly tavern tawny taxed taxi taxicab taxing taxman teach teacup teak teal team teapot tear tease teaser tech tedium teem teen teeter teeth tell teller temp temper tempi temple tempo tempt tenant tench tend tender tendon tenet tennis tenon tenor tenpin tense tensor tent tenth tenure tepee tepid tequila term tern terry terse test testa tester testy tether tetra text than thane thank that thatch thaw their theism theist them theme then thence theory there thereby therm these thesis theta they thick thief thigh thin thing think thinly third thirst thirty this thong thorax thorn thorny thorp those though thrall thread threat three thresh threw thrice thrift thrill thrip thrive throat throb throne throng throw thrown thrush thrust thud thug thumb thump thus thusly thwack thyme thymine thymus tiara tibia tick ticker ticket tickle tidal tidbit tide tidily tiding tidy tied tier tierce tiff tiger tigger tight tilde tile tiled tiler tiling till tiller tilt timber timbre time timed timely timer timid timing tinder tine ting tinge tingle tingly tinker tinkle tinned tinny tinsel tint tiny tipped tipper tippy tiptoe tiptop tirade tire tired tiring tissue tithe title titled titter tittle tizzy toad toady toast toasty tobacco today toddle toddy toed toffee tofu toga toggle toil toilet tokay token told tole toll tomato tomb tomboy tomcat tome tonal tone toned toner tong tongue tonic tonsil took tool toon toot tooth toothy topaz topi topic topped topper topple tops toque torch tore torero torn toro torpedo torpid torpor torque torrid torso tort toss total tote totem totter toucan touch touchy tough toupee tour tourer tousle tout toward towel tower towing town toxin toying trace tracer track tract trade trader tragic trail train traipse trait tram trance trap trauma travel trawl tray tread treat treaty treble tree treed trek tremor trench trend tress trews triable triad triage trial tribal tribe trice trick tricky tried trier trifle trig trike trilby trill trim trine trio triode trip tripe triple triply tripod trite triune trivet trivia trod trodden troika troll tromp troop trope trophy tropic trough troupe trout trove trowel truant truce truck trudge true truer truism truly trunk truss trust trusty truth trying tryout tryst tsar tsetse tuba tubal tubby tube tuber tubing tuck tuft tule tulip tulle tulsi tumble tummy tumult tuna tunable tundra tune tuned tuner tunic tuning tunnel tuque turban turbid turbo turbot tureen turf turgid turkey turn turner turnip turret turtle tusk tussle tutor tuts tutti tutu tuxedo twang twangy tweak tweet twelve twenty twerp twice twig twiggy twill twin twinge twirl twist twisty tycoon tying tyke type typhoon typify typist typo tyrant ulna ulnar ultra umber umbra umlaut umpire unable unborn uncial uncle unclog uncork unction uncut under undid undies undo undock undone undue unduly unease uneasy uneven unfair unfit unfold unfree unfurl unholy unhook unhurt unify union unique unison unit unite unity unjust unkept unkind unknown unless unlike unlink unlit unload unlock unmade unmake unmask unmet unpack unpaid unpick unplug unread unreal unrest unroll unruly unsafe unsaid unseal unseat unseen unsold unspent unsung unsure untidy untie untied until unto untold untrue unused unveil unwary unwed unwell unwind unwise unworn unwrap upas update upend upheld uphill uphold upkeep upland uplift uplink upload upmost upon upper upping uproar uproot upset upshot upside upstart uptake uptown upturn upward upwind urban urbane urchin urea uremic urge urgent ursine usable usage used useful user usher usual usurp usury uterus utmost utopia utter uvula vacant vacate vaccine vacuum vagary vague vagus vain vainly vale valet valid valise valley valor value valued valve vamp vane vanish vanity vapid vapor varied varna vary vase vassal vast vastly vault veal vector veer veery veil vein velar vellum velvet velvety venal vend vender vendor veneer venous vent venue verb verbal verge verify verily verity vernal verse versed versus vertex verve vervet very vesper vessel vest vestal vestry vetch veto vexed viable vial vice viceroy victim victor video view viewer vigil vigor vilify villa vine vinyl viol viola violet violin viper virago viral virile virtue visa visage viscus vise vision visit visor vista visual vita vital vivid vividly vixen vizier vocal vogue voice voiced void voile vole volley volt volume vortex vote voter voting votive vouch vowed vowel voyage vying wacky wade wader wadi wading wafer waffle waft wage waged wager waggle wagon waif wail wailer waist wait waiter waive waiver wake waking wale walk walker wall wallet wallop wallow walnut walrus waltz wampum wand wander wane waned wangle waning wanly want wanton warble ward warden ware warily warm warmer warmly warmth warn warp warrant wary wasabi wasp wast waste waster watch water watery watt wave waved waver waving wavy waxing waxy wayang ways weak weaken weakly weal wealth wean weapon wear wearer weary weasel weave weaved weaver webbed wedded wedge wedged wedlock week weekly weeny weigh weight weir weird weld welder well welt welter wend went wept were west wetted wetter whack whale whaler wham wharf what wheat wheel wheeze wheezy whelk whelp when whence where whet whew whey which whiff while whilst whim whinny whiny whir whirl whisk whisker whist white whited whiten whiz whoa whole wholly whom whoop whoosh whorl whose wick wicker wicket wide widely widen widow width wield wiener wife wifely wigged wiggle wiggly wigwam wild wilder wildly wile will willow wilt wily wimp wince winch wind winder window windup windy wing winger wink winner winnow winter wintry wipe wiper wire wired wiring wiry wisdom wise wisely wiseman wiser wish wisher wisp wispy with wither within witted witty wizard wobble wobbly woeful woke wold wolf woman womb wombat wonder wonky wood wooden woodsy woof woofer wooing wool woolen woolly woozy word wordy wore work worker world worm wormer wormy worn worry worse worsen worst wort worth worthy would wove woven wrack wraith wrap wrapped wrasse wreak wreck wren wrench wrest wretch wring wrist writ write writer writhe wrong wrung wryly wuss xenon xylem xylene yacht yahoo yammer yang yank yard yarn yarrow yawn yawner yeah year yearly yearn yeast yeasty yell yellow yelp yield yodel yoga yogi yoke yokel yolk yonder yore young your youth yuan yuca yucca yuck yurt zagged zany zeal zealot zebra zenith zephyr zero zest zesty zeta zigzag zinc zing zipper zippy zircon zodiac zonal zone zoned zoning zoom zoster zygote";

export const WORD_LIST = Object.freeze(WORD_LIST_RAW.split(' '));
export const WORD_LIST_SIZE = WORD_LIST.length; // 8192 = 2^13
export const BITS_PER_WORD = 13;

// RFC 8410 Ed25519 PKCS#8 (48 B) and SPKI (44 B) static DER prefixes
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function fromHex(hex) {
  const clean = String(hex || '').replace(/\s+/g, '');
  if (!/^[0-9a-fA-F]*$/.test(clean) || (clean.length & 1) !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length >>> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function w32BE(buf, off, val) {
  buf[off] = (val >>> 24) & 0xff;
  buf[off + 1] = (val >>> 16) & 0xff;
  buf[off + 2] = (val >>> 8) & 0xff;
  buf[off + 3] = val & 0xff;
}

function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

// ===========================================================================
// 1. 6-Word Human Safety Numbers (78-bit deterministic voice fingerprint)
// ===========================================================================

/**
 * Deterministically maps a 32-byte digest (Uint8Array or 64-char hex string)
 * to 6 voice-verifiable words (6 * 13 = 78 bits, big-endian bit extraction).
 */
export function safetyWordsFromDigest(digestOrHex, count = 6) {
  const bytes = typeof digestOrHex === 'string' ? fromHex(digestOrHex) : new Uint8Array(digestOrHex);
  if (bytes.byteLength < Math.ceil((count * 13) / 8)) {
    throw new Error('Digest too short for safety words');
  }
  const words = [];
  let bitPos = 0;
  for (let i = 0; i < count; i++) {
    let idx = 0;
    for (let b = 0; b < 13; b++) {
      const byteIdx = bitPos >>> 3;
      const bitInByte = 7 - (bitPos & 7);
      idx = (idx << 1) | ((bytes[byteIdx] >>> bitInByte) & 1);
      bitPos++;
    }
    words.push(WORD_LIST[idx]);
  }
  return words;
}

export function formatSafetyPhrase(digestOrHex, sep = ' ') {
  return safetyWordsFromDigest(digestOrHex, 6).join(sep);
}

// ===========================================================================
// 2. CSPRNG Diceware Passphrase Generator & Live Entropy Readout
// ===========================================================================

/**
 * Generates a CSPRNG passphrase of 6 unbiased words from the 8,192-word list
 * (exact 78.0 bits of entropy, zero modulo bias since 8192 = 2^13).
 */
export function generateDicewarePassphrase(wordCount = 6, separator = '-') {
  const count = Math.max(4, Math.min(12, Number(wordCount) || 6));
  const rnd = new Uint16Array(count);
  crypto.getRandomValues(rnd);
  const words = [];
  for (let i = 0; i < count; i++) {
    words.push(WORD_LIST[rnd[i] & 0x1fff]);
  }
  rnd.fill(0);
  const passphrase = words.join(separator);
  const bits = count * BITS_PER_WORD;
  return { passphrase, words, bits };
}

const WORD_SET = new Set(WORD_LIST);

/**
 * Honest entropy estimate for user-entered or Diceware passphrases.
 */
export function estimatePassphraseEntropy(pass) {
  const s = String(pass || '');
  if (!s) return { bits: 0, label: 'None', isDiceware: false };
  const tokens = s.toLowerCase().trim().split(/[\s._-]+/).filter(Boolean);
  if (tokens.length >= 4 && tokens.every((t) => WORD_SET.has(t))) {
    const bits = tokens.length * BITS_PER_WORD;
    const label = bits >= 75 ? 'Strong' : bits >= 52 ? 'Good' : 'Fair';
    return { bits, label, isDiceware: true, wordCount: tokens.length };
  }
  let charset = 0;
  if (/[a-z]/.test(s)) charset += 26;
  if (/[A-Z]/.test(s)) charset += 26;
  if (/[0-9]/.test(s)) charset += 10;
  if (/[^a-zA-Z0-9\s]/.test(s)) charset += 32;
  if (/\s/.test(s)) charset += 1;
  const rawBits = charset > 1 ? Math.round(s.length * Math.log2(charset)) : 0;
  // Cap optimistic character-class estimate for short strings
  const bits = Math.min(256, rawBits);
  const label = bits >= 75 ? 'Strong' : bits >= 50 ? 'Good' : bits >= 32 ? 'Fair' : 'Weak';
  return { bits, label, isDiceware: false };
}

// ===========================================================================
// 3. Optional Ed25519 Authenticated Sender Signatures (PIVAULT-RECEIPT-V1)
//    with ML-DSA-65 Agile Hook + Recipient Binding
// ===========================================================================

async function importEd25519Private(seed32) {
  const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed32);
  try {
    return await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  } finally {
    pkcs8.fill(0);
  }
}

async function importEd25519Public(pub32) {
  try {
    return await crypto.subtle.importKey('raw', pub32, { name: 'Ed25519' }, true, ['verify']);
  } catch {
    const spki = concatBytes(ED25519_SPKI_PREFIX, pub32);
    return await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, true, ['verify']);
  }
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

let cachedSlhDsa = null;
async function loadSlhDsa(explicit = null) {
  if (explicit) return explicit;
  if (cachedSlhDsa) return cachedSlhDsa;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_SLHDSA__) {
    cachedSlhDsa = globalThis.__BRAVE_NEW_SLHDSA__;
    return cachedSlhDsa;
  }
  for (const spec of ['./slh-dsa.js', './slh-dsa.mjs']) {
    try { cachedSlhDsa = await import(spec); return cachedSlhDsa; } catch {}
  }
  throw new Error('Unable to locate slh-dsa module');
}

function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || '').replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Generates an Ed25519 (default) or Hybrid Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f
 * ({ pq: true }) sender signing identity.
 */
export async function generateSenderIdentity(label = '', options = {}) {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const seed32 = pkcs8.slice(pkcs8.byteLength - 32);
  pkcs8.fill(0);
  if (options && options.pq) {
    const slh = await loadSlhDsa(options.slhDsa);
    const eng = await slh.initSlhDsaEngine(options.cryptoEngine || null);
    const slhKp = slh.slhDsaKeyGen(eng);
    const fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V2:'), rawPub, slhKp.pk));
    const fpHex = toHex(fpBytes);
    const slhPkHex = toHex(slhKp.pk);
    const slhSkHex = toHex(slhKp.sk);
    slhKp.sk.fill(0);
    return {
      alg: 'Ed25519+SLH-DSA-SHAKE-256f',
      pq: true,
      seedHex: toHex(seed32),
      pubHex: toHex(rawPub),
      slhPkHex,
      slhSkHex,
      fpHex,
      safetyWords: formatSafetyPhrase(fpBytes),
      label: String(label || '').trim().slice(0, 48),
    };
  }
  const fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V1:'), rawPub));
  const fpHex = toHex(fpBytes);
  return {
    alg: 'Ed25519',
    pq: false,
    pqHook: 'SLH-DSA-SHAKE-256f-available',
    seedHex: toHex(seed32),
    pubHex: toHex(rawPub),
    fpHex,
    safetyWords: formatSafetyPhrase(fpBytes),
    label: String(label || '').trim().slice(0, 48),
  };
}

export async function senderIdentityFromSeedHex(seedHex, label = '') {
  const seed32 = fromHex(seedHex);
  if (seed32.byteLength !== 32) throw new Error('Ed25519 signing seed must be 32 bytes (64 hex chars)');
  try {
    const priv = await importEd25519Private(seed32);
    const jwk = await crypto.subtle.exportKey('jwk', priv);
    if (!jwk.x) throw new Error('Could not derive Ed25519 public key from seed');
    const pad = jwk.x.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(pad + (pad.length % 4 ? '='.repeat(4 - (pad.length % 4)) : ''));
    const rawPub = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) rawPub[i] = bin.charCodeAt(i);
    const fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V1:'), rawPub));
    const fpHex = toHex(fpBytes);
    return {
      alg: 'Ed25519',
      pqHook: 'ML-DSA-65-reserved',
      seedHex: toHex(seed32),
      pubHex: toHex(rawPub),
      fpHex,
      safetyWords: formatSafetyPhrase(fpBytes),
      label: String(label || '').trim().slice(0, 48),
    };
  } finally {
    seed32.fill(0);
  }
}

async function buildReceiptTranscript({ note = '', files = [], recipientFp = '', version = 1 }) {
  const noteBytes = ENC.encode(String(note || ''));
  const recBytes = ENC.encode(String(recipientFp || '').toLowerCase());
  const dom = version === 2 ? 'PIVAULT-RECEIPT-V2\0' : 'PIVAULT-RECEIPT-V1\0';
  const parts = [ENC.encode(dom)];
  const lNote = new Uint8Array(4); w32BE(lNote, 0, noteBytes.byteLength);
  parts.push(lNote, noteBytes);
  const lFiles = new Uint8Array(4); w32BE(lFiles, 0, files.length);
  parts.push(lFiles);
  for (const f of files) {
    const nm = ENC.encode(String(f.name || 'file.bin'));
    const tp = ENC.encode(String(f.type || 'application/octet-stream'));
    const fb = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes);
    const fHash = await sha256Bytes(fb);
    const lNm = new Uint8Array(4); w32BE(lNm, 0, nm.byteLength);
    const lTp = new Uint8Array(4); w32BE(lTp, 0, tp.byteLength);
    parts.push(lNm, nm, lTp, tp, fHash);
  }
  const lRec = new Uint8Array(4); w32BE(lRec, 0, recBytes.byteLength);
  parts.push(lRec, recBytes);
  return concatBytes(...parts);
}

/**
 * Signs an envelope payload ({ note, files }) with Ed25519 (PIVAULT-RECEIPT-V1)
 * OR Hybrid Ed25519 + SLH-DSA-SHAKE-256f (PIVAULT-RECEIPT-V2 when identity has slhSkHex).
 */
export async function signEnvelopeAuth({ note = '', files = [], recipientFp = '' }, identity, options = {}) {
  const seed32 = fromHex(identity.seedHex);
  if (seed32.byteLength !== 32) throw new Error('Invalid Ed25519 signing seed');
  const isPqHybrid = Boolean(identity.slhSkHex && identity.slhPkHex);
  try {
    const priv = await importEd25519Private(seed32);
    const transcript = await buildReceiptTranscript({ note, files, recipientFp, version: isPqHybrid ? 2 : 1 });
    const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', priv, transcript));
    const pubBytes = fromHex(identity.pubHex);
    if (isPqHybrid) {
      const slh = await loadSlhDsa(options.slhDsa);
      const eng = await slh.initSlhDsaEngine(options.cryptoEngine || null);
      const slhSk = fromHex(identity.slhSkHex);
      const slhPk = fromHex(identity.slhPkHex);
      try {
        const slhSig = slh.slhDsaSign(transcript, slhSk, { cryptoEngine: eng, deterministic: Boolean(options.deterministic) });
        const fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V2:'), pubBytes, slhPk));
        const fpHex = toHex(fpBytes);
        return {
          v: 2,
          protocol: 'PIVAULT-RECEIPT-V2',
          alg: 'Ed25519+SLH-DSA-SHAKE-256f',
          pubHex: toHex(pubBytes),
          slhPubHex: toHex(slhPk),
          fpHex,
          safetyWords: formatSafetyPhrase(fpBytes),
          label: String(identity.label || '').trim().slice(0, 48),
          recipientBound: Boolean(recipientFp),
          sigHex: toHex(sig),
          slhSigB64: bytesToB64(slhSig),
        };
      } finally {
        slhSk.fill(0);
      }
    }
    const fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V1:'), pubBytes));
    const fpHex = toHex(fpBytes);
    return {
      v: 1,
      protocol: 'PIVAULT-RECEIPT-V1',
      alg: 'Ed25519',
      pqHook: 'SLH-DSA-SHAKE-256f-available',
      pubHex: toHex(pubBytes),
      fpHex,
      safetyWords: formatSafetyPhrase(fpBytes),
      label: String(identity.label || '').trim().slice(0, 48),
      recipientBound: Boolean(recipientFp),
      sigHex: toHex(sig),
    };
  } finally {
    seed32.fill(0);
  }
}

/**
 * Verifies an envelope's embedded Ed25519 (V1) or Hybrid Ed25519 + SLH-DSA-SHAKE-256f (V2) auth block.
 * For V2 receipts, BOTH Ed25519 AND SLH-DSA-SHAKE-256f signatures MUST verify.
 */
export async function verifyEnvelopeAuth(envelope, { recipientFp = '', expectSigner = '', slhDsa = null, cryptoEngine = null } = {}) {
  const auth = envelope?.auth;
  if (!auth) {
    if (expectSigner) {
      throw new Error('Expected a signed drop from ' + expectSigner + ', but this drop is unsigned');
    }
    return { signed: false, verified: false };
  }
  const isV2 = auth.v === 2 && auth.alg === 'Ed25519+SLH-DSA-SHAKE-256f';
  const isV1 = auth.v === 1 && auth.alg === 'Ed25519';
  if ((!isV1 && !isV2) || typeof auth.pubHex !== 'string' || typeof auth.sigHex !== 'string') {
    throw new Error('Malformed sender signature block');
  }
  const pubBytes = fromHex(auth.pubHex);
  const sigBytes = fromHex(auth.sigHex);
  if (pubBytes.byteLength !== 32 || sigBytes.byteLength !== 64) {
    throw new Error('Invalid Ed25519 public key or signature length');
  }
  const pubKey = await importEd25519Public(pubBytes);
  const boundFp = auth.recipientBound ? recipientFp : '';
  const transcript = await buildReceiptTranscript({
    note: envelope.note || '',
    files: (envelope.files || []).map(file => {
      const name = file[Symbol.for("brave.receiptName")];
      if (!name) return file;
      if (file.name !== name.display) throw new Error("Signed filename changed after opening");
      return { ...file, name: name.original };
    }),
    recipientFp: boundFp,
    version: isV2 ? 2 : 1,
  });
  const okEd = await crypto.subtle.verify('Ed25519', pubKey, sigBytes, transcript);
  if (!okEd) {
    throw new Error('Sender Ed25519 signature verification failed (tampered or wrong recipient)');
  }

  let fpBytes;
  if (isV2) {
    if (typeof auth.slhPubHex !== 'string' || typeof auth.slhSigB64 !== 'string') {
      throw new Error('Malformed PIVAULT-RECEIPT-V2 SLH-DSA signature block');
    }
    const slhPk = fromHex(auth.slhPubHex);
    const slhSig = b64ToBytes(auth.slhSigB64);
    const slh = await loadSlhDsa(slhDsa);
    const eng = await slh.initSlhDsaEngine(cryptoEngine);
    const okSlh = slh.slhDsaVerify(transcript, slhSig, slhPk, { cryptoEngine: eng });
    if (!okSlh) {
      throw new Error('Sender SLH-DSA-SHAKE-256f post-quantum signature verification failed');
    }
    fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V2:'), pubBytes, slhPk));
  } else {
    fpBytes = await sha256Bytes(concatBytes(ENC.encode('PIVAULT-SIGNER-V1:'), pubBytes));
  }
  const fpHex = toHex(fpBytes);
  const safetyWords = formatSafetyPhrase(fpBytes);

  if (expectSigner) {
    const normExp = String(expectSigner).trim().toLowerCase().replace(/[-\s]+/g, ' ');
    const normExpHex = String(expectSigner).trim().toLowerCase().replace(/[^0-9a-f]/g, '');
    const matched =
      normExp === safetyWords ||
      (normExpHex.length >= 12 && (fpHex.startsWith(normExpHex) || auth.pubHex.toLowerCase().startsWith(normExpHex)));
    if (!matched) {
      throw new Error('Sender signer mismatch: verified ' + safetyWords + ' (' + fpHex.slice(0, 16) + '), expected ' + expectSigner);
    }
  }
  return {
    signed: true,
    verified: true,
    pqSigned: isV2,
    alg: isV2 ? 'Ed25519+SLH-DSA-SHAKE-256f' : 'Ed25519',
    pqHook: isV2 ? 'SLH-DSA-SHAKE-256f-verified' : (auth.pqHook || 'SLH-DSA-SHAKE-256f-available'),
    pubHex: toHex(pubBytes),
    ...(isV2 ? { slhPubHex: auth.slhPubHex } : {}),
    fpHex,
    safetyWords,
    label: typeof auth.label === 'string' ? auth.label : '',
    recipientBound: Boolean(auth.recipientBound),
  };
}

// ===========================================================================
// 4. Interactive Wire Proof Byte & Shannon Entropy Analyzer
// ===========================================================================

export function computeShannonEntropy(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (!b.byteLength) return { bitsPerByte: 0, distinctValues: 0 };
  const counts = new Uint32Array(256);
  for (let i = 0; i < b.byteLength; i++) counts[b[i]]++;
  let h = 0;
  let distinct = 0;
  const n = b.byteLength;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      distinct++;
      const p = c / n;
      h -= p * Math.log2(p);
    }
  }
  return { bitsPerByte: Number(h.toFixed(4)), distinctValues: distinct };
}

export function formatHexRows(bytes, maxBytes = 64) {
  const slice = bytes.subarray(0, Math.min(bytes.byteLength, maxBytes));
  const rows = [];
  for (let off = 0; off < slice.byteLength; off += 16) {
    const chunk = slice.subarray(off, Math.min(slice.byteLength, off + 16));
    const addr = off.toString(16).padStart(4, '0');
    const hex = Array.from(chunk, (x) => x.toString(16).padStart(2, '0')).join(' ');
    rows.push(addr + '  ' + hex);
  }
  return rows.join('\n');
}

export function inspectWireProof(ciphertextBytes, meta = {}) {
  const b = ciphertextBytes instanceof Uint8Array ? ciphertextBytes : new Uint8Array(ciphertextBytes);
  const magic = String.fromCharCode(...b.subarray(0, Math.min(8, b.byteLength)));
  const isBne2 = magic.startsWith('BNE2');
  const isPiv2 = magic.startsWith('PIVAULT2');
  const isPiv1 = magic.startsWith('PIVAULT1');

  // Compute Shannon entropy on payload ciphertext body (excluding structured header) AND full blob
  let ctBody = b;
  let protocol = 'UNKNOWN';
  let version = '?';
  let kdf = 'Direct 256-bit CSPRNG key';
  let flagsHex = '0x00';
  let cmt4Hex = '';
  let rtagHex = '';
  let saltHex = '';
  let noncePrefixHex = '';
  let chunkSize = 65536;
  let chunks = meta.chunks || 1;

  if (isBne2 && b.byteLength >= 66) {
    protocol = 'BNE2';
    version = '2.0';
    const flags = b[4];
    const prof = b[5];
    chunkSize = ((b[6] << 24) | (b[7] << 16) | (b[8] << 8) | b[9]) >>> 0;
    const iters = ((b[10] << 24) | (b[11] << 16) | (b[12] << 8) | b[13]) >>> 0;
    flagsHex = '0x' + flags.toString(16).padStart(2, '0');
    saltHex = toHex(b.subarray(14, 30));
    noncePrefixHex = toHex(b.subarray(30, 34));
    cmt4Hex = toHex(b.subarray(34, 66));
    if (flags & 4) {
      kdf = prof === 2 ? 'Argon2id (256 MiB, t=4, p=1)' : 'Argon2id (64 MiB, t=3, p=1)';
    } else if (flags & 1) {
      kdf = 'PBKDF2-SHA256 (' + iters.toLocaleString() + ' iters)';
    }
    if (flags & 8) {
      kdf += ' · Dual-Cipher (XChaCha20 + AES-256-GCM) · SHA-512^SHA3-512';
    }
    ctBody = b.subarray(66);
  } else if (isPiv2 && b.byteLength >= 128) {
    protocol = 'PIVAULT2';
    version = String(b[8] | (b[9] << 8));
    const suiteId = b[10] | (b[11] << 8);
    const bitmap = b[12] | (b[13] << 8);
    const totalHdr = (b[24] | (b[25] << 8) | (b[26] << 16) | (b[27] << 24)) >>> 0;
    flagsHex = '0x' + suiteId.toString(16).padStart(4, '0') + ' (bitmap 0x' + bitmap.toString(16).padStart(4, '0') + ')';
    saltHex = toHex(b.subarray(32, 48));
    rtagHex = toHex(b.subarray(48, 80));
    cmt4Hex = toHex(b.subarray(80, 112));
    const hashLabel = (bitmap & 0x0020) ? 'Dual-Hash (SHA-512^SHA3-512)' : 'SHA3-512';
    kdf = (bitmap & 0x0040) ? `Universal KEM (${hashLabel}) + Argon2id PSK` : `Universal ${hashLabel} KEM Combiner`;
    ctBody = b.subarray(Math.min(totalHdr, b.byteLength));
  } else if (isPiv1 && b.byteLength >= 64) {
    protocol = 'PIVAULT1';
    version = '1';
    const suiteId = b[10] | (b[11] << 8);
    flagsHex = '0x' + suiteId.toString(16).padStart(4, '0');
    kdf = suiteId === 0x0106 ? 'Triple-L5 KEM + PSK' : 'Triple-L5 KEM';
  }

  const bodyEntropy = computeShannonEntropy(ctBody.byteLength >= 32 ? ctBody : b);
  const fullEntropy = computeShannonEntropy(b);
  return {
    protocol,
    version,
    flagsHex,
    kdf,
    chunkSize,
    chunks,
    originalBytes: meta.originalBytes ?? null,
    paddedBytes: meta.paddedBytes ?? null,
    ciphertextBytes: b.byteLength,
    saltHex,
    noncePrefixHex,
    rtagHex,
    cmt4Hex,
    shannonBitsPerByte: bodyEntropy.bitsPerByte,
    fullBitsPerByte: fullEntropy.bitsPerByte,
    distinctBytes: fullEntropy.distinctValues,
    first64Hex: formatHexRows(b, 64),
  };
}
