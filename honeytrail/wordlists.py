"""Word lists used to build fake customers.

Everything here is generic: common US first and last names, generic street
names, and real city / state / ZIP combinations so addresses look plausible.
Street numbers and street names are combined at random, so an address is not
meant to point at any real home. Phone numbers always use the 555-01XX block,
which is reserved for fiction and never assigned to a real line.
"""

FIRST_NAMES = """
James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William
Barbara Richard Susan Joseph Jessica Thomas Sarah Christopher Karen Charles Lisa
Daniel Nancy Matthew Betty Anthony Sandra Mark Margaret Donald Ashley Steven
Kimberly Andrew Emily Paul Donna Joshua Michelle Kenneth Carol Kevin Amanda Brian
Melissa George Deborah Timothy Stephanie Ronald Dorothy Jason Rebecca Edward
Sharon Jeffrey Laura Ryan Cynthia Jacob Amy Gary Kathleen Nicholas Angela Eric
Shirley Jonathan Brenda Stephen Emma Larry Anna Justin Pamela Scott Nicole
Brandon Samantha Benjamin Katherine Samuel Christine Gregory Debra Alexander
Rachel Patrick Carolyn Frank Janet Raymond Maria Jack Olivia Dennis Heather
Jerry Helen Tyler Catherine Aaron Diane Jose Julie Adam Victoria Nathan Joyce
Henry Lauren Zachary Kelly Douglas Christina Peter Ruth Kyle Joan Noah Virginia
Ethan Judith Jeremy Evelyn Walter Hannah Christian Andrea Keith Megan Roger
Cheryl Terry Jacqueline Austin Madison Sean Teresa Gerald Abigail Carl Sophia
Harold Martha Dylan Sara Arthur Gloria Lawrence Janice Jordan Kathryn Jesse Ann
Bryan Isabella Billy Judy Bruce Charlotte Gabriel Julia Joe Grace Logan Amber
Alan Alice Juan Jean Albert Denise Willie Frances Elijah Danielle Wayne Marilyn
Randy Natalie Vincent Beverly Mason Diana Roy Brittany Ralph Theresa Bobby Kayla
Russell Alexis Bradley Doris Philip Lori Eugene Tiffany
""".split()

LAST_NAMES = """
Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez
Hernandez Lopez Gonzalez Wilson Anderson Thomas Taylor Moore Jackson Martin Lee
Perez Thompson White Harris Sanchez Clark Ramirez Lewis Robinson Walker Young
Allen King Wright Scott Torres Nguyen Hill Flores Green Adams Nelson Baker Hall
Rivera Campbell Mitchell Carter Roberts Gomez Phillips Evans Turner Diaz Parker
Cruz Edwards Collins Reyes Stewart Morris Morales Murphy Cook Rogers Gutierrez
Ortiz Morgan Cooper Peterson Bailey Reed Kelly Howard Ramos Kim Cox Ward
Richardson Watson Brooks Chavez Wood James Bennett Gray Mendoza Ruiz Hughes Price
Alvarez Castillo Sanders Patel Myers Long Ross Foster Jimenez Powell Jenkins
Perry Russell Sullivan Bell Coleman Butler Henderson Barnes Gonzales Fisher
Vasquez Simmons Romero Jordan Patterson Alexander Hamilton Graham Reynolds
Griffin Wallace Moreno West Cole Hayes Bryant Herrera Gibson Ellis Tran Medina
Aguilar Stevens Murray Ford Castro Marshall Owens Harrison Fernandez McDonald
Woods Washington Kennedy Wells Vargas Henry Chen Freeman Webb Tucker Guzman
Burns Crawford Olson Simpson Porter Hunter Gordon Mendez Silva Shaw Snyder Mason
Dixon Munoz Hunt Hicks Holmes Palmer Wagner Black Robertson Boyd Rose Stone
Salazar Fox Warren Mills Meyer Rice Schmidt Garza Daniels Ferguson Nichols
Stephens Soto Weaver Ryan Gardner Payne Grant Dunn Kelley Spencer Hawkins Arnold
Pierce Vazquez Hansen Peters Santos Hart Bradley Knight Elliott Cunningham Duncan
Armstrong Hudson Carroll Lane Riley Andrews Alvarado Ray Delgado Berry Perkins
Hoffman Johnston Matthews Pena Richards Contreras Willis Carpenter Lawrence
Sandoval
""".split()

STREET_NAMES = """
Oak Maple Cedar Pine Elm Walnut Willow Birch Hickory Chestnut Spruce Sycamore
Poplar Magnolia Dogwood Laurel Juniper Aspen Hawthorn Linden Park Lake Hill
River Spring Meadow Ridge Valley Forest Prairie Orchard Garden Mill Church
School Center Union Franklin Lincoln Jefferson Madison Washington Jackson Adams
Monroe Harrison Grant Sherman Lafayette Highland Fairview Sunset Ridgeway
Brookside Westwood Kingston Hampton Wellington Stratford Ashford Clearview
""".split()

STREET_SUFFIXES = ["St", "Ave", "Rd", "Dr", "Ln", "Ct", "Blvd", "Way", "Pl", "Cir"]

# (city, state, ZIP, area code) - real places so the rows look normal.
CITIES = [
    ("Toledo", "OH", "43615", "419"), ("Columbus", "OH", "43214", "614"),
    ("Cleveland", "OH", "44111", "216"), ("Dayton", "OH", "45419", "937"),
    ("Cincinnati", "OH", "45238", "513"), ("Akron", "OH", "44313", "330"),
    ("Ann Arbor", "MI", "48104", "734"), ("Grand Rapids", "MI", "49503", "616"),
    ("Lansing", "MI", "48911", "517"), ("Fort Wayne", "IN", "46804", "260"),
    ("Indianapolis", "IN", "46220", "317"), ("Chicago", "IL", "60657", "773"),
    ("Naperville", "IL", "60540", "630"), ("Milwaukee", "WI", "53211", "414"),
    ("Madison", "WI", "53711", "608"), ("Minneapolis", "MN", "55408", "612"),
    ("St. Louis", "MO", "63109", "314"), ("Kansas City", "MO", "64111", "816"),
    ("Louisville", "KY", "40205", "502"), ("Lexington", "KY", "40502", "859"),
    ("Nashville", "TN", "37212", "615"), ("Knoxville", "TN", "37919", "865"),
    ("Pittsburgh", "PA", "15217", "412"), ("Philadelphia", "PA", "19147", "215"),
    ("Buffalo", "NY", "14216", "716"), ("Albany", "NY", "12203", "518"),
    ("Hartford", "CT", "06105", "860"), ("Providence", "RI", "02906", "401"),
    ("Portland", "ME", "04101", "207"), ("Burlington", "VT", "05401", "802"),
    ("Richmond", "VA", "23221", "804"), ("Raleigh", "NC", "27608", "919"),
    ("Charlotte", "NC", "28203", "704"), ("Charleston", "SC", "29401", "843"),
    ("Atlanta", "GA", "30306", "404"), ("Savannah", "GA", "31401", "912"),
    ("Orlando", "FL", "32803", "407"), ("Tampa", "FL", "33606", "813"),
    ("Birmingham", "AL", "35209", "205"), ("New Orleans", "LA", "70115", "504"),
    ("Austin", "TX", "78704", "512"), ("Dallas", "TX", "75214", "214"),
    ("Houston", "TX", "77008", "713"), ("San Antonio", "TX", "78209", "210"),
    ("Denver", "CO", "80206", "303"), ("Boulder", "CO", "80302", "303"),
    ("Salt Lake City", "UT", "84105", "801"), ("Boise", "ID", "83702", "208"),
    ("Phoenix", "AZ", "85016", "602"), ("Tucson", "AZ", "85716", "520"),
    ("Albuquerque", "NM", "87106", "505"), ("Seattle", "WA", "98115", "206"),
    ("Spokane", "WA", "99203", "509"), ("Portland", "OR", "97214", "503"),
    ("Eugene", "OR", "97405", "541"), ("Sacramento", "CA", "95818", "916"),
    ("San Diego", "CA", "92104", "619"), ("Oakland", "CA", "94610", "510"),
    ("Omaha", "NE", "68132", "402"), ("Des Moines", "IA", "50312", "515"),
]

# Words for weak "canary" passwords. A canary password is word + year, which is
# exactly the kind of password a cracking tool finds first.
CANARY_WORDS = """
sunflower pumpkin cinnamon vanilla lavender autumn harvest candle bluebird
maple honey cookie peanut buttercup daisy shadow buster princess sunshine
summer winter blessed jasmine coffee rainbow chocolate cupcake sparkle meadow
""".split()

# Passwords common enough that bots everywhere try them. Only passwords on this
# list (or ones we planted ourselves) are ever stored or shown in plain text;
# anything else a bot tries is stored only as a keyed hash, because credential
# stuffing bots replay real people's leaked passwords.
COMMON_PASSWORDS = set("""
123456 123456789 12345678 12345 1234567 1234567890 1234 123 111111 000000
123123 654321 666666 121212 112233 123321 7777777 888888 987654321 11111111
password password1 password123 Password Password1 Password123 Password@123
P@ssw0rd p@ssw0rd passw0rd pass pass123 pass1234 admin admin1 admin12
admin123 admin1234 admin@123 Admin Admin123 Admin@123 administrator root
root123 toor test test1 test123 test1234 tester guest guest123 user user1
user123 demo demo123 qwerty qwerty1 qwerty123 qwertyuiop asdfgh asdf
asdf1234 zxcvbnm 1q2w3e 1q2w3e4r 1q2w3e4r5t q1w2e3r4 qazwsx 1qaz2wsx abc123
abc1234 abcd1234 a123456 aa123456 iloveyou welcome welcome1 welcome123
letmein monkey dragon master sunshine princess football baseball shadow
superman trustno1 secret secret123 changeme default login wordpress
wordpress1 wordpress123 wp wpadmin wp-admin wp123 blog blog123 site site123
web web123 webmaster website website123 shop shop123 store store123 manager
support info info123 office office123 temp temp123 hello hello123 love
iloveu 2020 2021 2022 2023 2024 2025 2026 qwe123 zaq12wsx 147258369 159753
""".split())

MARKETING_SOURCES = ["Google", "Instagram", "Facebook", "Friend", "Craft fair", "Etsy", "Email"]
