# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kinds of business the lead finder can search for (oaf-api#110): the part of the Places API's
category list that names businesses, from https://apidocs.geoapify.com/docs/places/ on 2026-12-12.
"""

__all__ = ["KINDS"]

_GROUPS = {
    "accommodation": """
        apartment chalet guest_house hostel hotel hut motel
    """,
    "activity": """
        community_center events_venue sport_club
    """,
    "camping": """
        camp_pitch camp_site caravan_site summer_camp
    """,
    "catering": """
        bar biergarten cafe cafe.bubble_tea cafe.cake cafe.coffee cafe.coffee_shop cafe.crepe
        cafe.dessert cafe.donut cafe.frozen_yogurt cafe.ice_cream cafe.tea cafe.waffle fast_food
        fast_food.burger fast_food.fish_and_chips fast_food.hot_dog fast_food.kebab
        fast_food.noodle fast_food.pita fast_food.pizza fast_food.ramen fast_food.salad
        fast_food.sandwich fast_food.soup fast_food.tacos fast_food.tapas fast_food.wings
        food_court ice_cream pub restaurant restaurant.afghan restaurant.african
        restaurant.american restaurant.arab restaurant.argentinian restaurant.asian
        restaurant.austrian restaurant.balkan restaurant.barbecue restaurant.bavarian
        restaurant.beef_bowl restaurant.belgian restaurant.bolivian restaurant.brazilian
        restaurant.burger restaurant.caribbean restaurant.chicken restaurant.chili
        restaurant.chinese restaurant.croatian restaurant.cuban restaurant.curry
        restaurant.czech restaurant.danish restaurant.dumpling restaurant.ethiopian
        restaurant.european restaurant.filipino restaurant.fish restaurant.fish_and_chips
        restaurant.french restaurant.friture restaurant.georgian restaurant.german
        restaurant.greek restaurant.hawaiian restaurant.hungarian restaurant.indian
        restaurant.indonesian restaurant.international restaurant.irish restaurant.italian
        restaurant.jamaican restaurant.japanese restaurant.kebab restaurant.korean
        restaurant.latin_american restaurant.lebanese restaurant.malay restaurant.malaysian
        restaurant.mediterranean restaurant.mexican restaurant.moroccan restaurant.nepalese
        restaurant.noodle restaurant.oriental restaurant.pakistani restaurant.persian
        restaurant.peruvian restaurant.pita restaurant.pizza restaurant.portuguese
        restaurant.ramen restaurant.regional restaurant.russian restaurant.sandwich
        restaurant.seafood restaurant.soup restaurant.spanish restaurant.steak_house
        restaurant.sushi restaurant.swedish restaurant.syrian restaurant.tacos
        restaurant.taiwanese restaurant.tapas restaurant.tex restaurant.thai restaurant.turkish
        restaurant.ukrainian restaurant.uzbek restaurant.vietnamese restaurant.western
        restaurant.wings taproom
    """,
    "childcare": """
        kindergarten
    """,
    "commercial": """
        agrarian antiques art baby_goods bag books chemist clothing clothing.accessories
        clothing.clothes clothing.kids clothing.men clothing.shoes clothing.sport
        clothing.underwear clothing.women convenience department_store discount_store
        elektronics energy florist food_and_drink food_and_drink.bakery food_and_drink.butcher
        food_and_drink.cheese_and_dairy food_and_drink.chocolate food_and_drink.coffee_and_tea
        food_and_drink.confectionery food_and_drink.deli food_and_drink.drinks
        food_and_drink.farm food_and_drink.frozen_food food_and_drink.fruit_and_vegetable
        food_and_drink.health_food food_and_drink.honey food_and_drink.ice_cream
        food_and_drink.nuts food_and_drink.organic food_and_drink.pasta food_and_drink.rice
        food_and_drink.seafood food_and_drink.spices furniture_and_interior
        furniture_and_interior.bathroom furniture_and_interior.bed furniture_and_interior.carpet
        furniture_and_interior.curtain furniture_and_interior.kitchen
        furniture_and_interior.lighting garden gift_and_souvenir health_and_beauty
        health_and_beauty.cosmetics health_and_beauty.hearing_aids health_and_beauty.herbalist
        health_and_beauty.medical_supply health_and_beauty.optician health_and_beauty.pharmacy
        health_and_beauty.wigs hobby hobby.anime hobby.art hobby.brewing hobby.collecting
        hobby.games hobby.model hobby.music hobby.photo hobby.sewing_and_knitting
        houseware_and_hardware houseware_and_hardware.building_materials
        houseware_and_hardware.building_materials.doors
        houseware_and_hardware.building_materials.flooring
        houseware_and_hardware.building_materials.glaziery
        houseware_and_hardware.building_materials.paint
        houseware_and_hardware.building_materials.tiles
        houseware_and_hardware.building_materials.windows houseware_and_hardware.doityourself
        houseware_and_hardware.fireplace houseware_and_hardware.hardware_and_tools
        houseware_and_hardware.swimming_pool jewelry kiosk marketplace newsagent
        outdoor_and_sport outdoor_and_sport.bicycle outdoor_and_sport.diving
        outdoor_and_sport.fishing outdoor_and_sport.golf outdoor_and_sport.hunting
        outdoor_and_sport.ski outdoor_and_sport.water_sports pet pyrotechnics second_hand
        shopping_mall stationery supermarket toy_and_game trade vehicle video_and_music watches
        wedding
    """,
    "education": """
        college driving_school language_school library music_school school university
    """,
    "entertainment": """
        activity_park activity_park.climbing activity_park.trampoline amusement_arcade aquarium
        bowling_alley cinema culture culture.arts_centre culture.gallery culture.theatre
        escape_game miniature_golf museum planetarium theme_park water_park zoo
    """,
    "healthcare": """
        clinic_or_praxis clinic_or_praxis.allergology clinic_or_praxis.cardiology
        clinic_or_praxis.dermatology clinic_or_praxis.endocrinology
        clinic_or_praxis.gastroenterology clinic_or_praxis.general clinic_or_praxis.gynaecology
        clinic_or_praxis.occupational clinic_or_praxis.ophthalmology
        clinic_or_praxis.orthopaedics clinic_or_praxis.otolaryngology
        clinic_or_praxis.paediatrics clinic_or_praxis.psychiatry clinic_or_praxis.pulmonology
        clinic_or_praxis.radiology clinic_or_praxis.rheumatology clinic_or_praxis.trauma
        clinic_or_praxis.urology clinic_or_praxis.vascular_surgery dentist dentist.orthodontics
        hospital pharmacy
    """,
    "leisure": """
        spa spa.public_bath spa.sauna
    """,
    "office": """
        accountant advertising_agency architect association charity company consulting coworking
        educational_institution employment_agency energy_supplier estate_agent financial
        financial_advisor forestry foundation insurance it lawyer logistics newspaper non_profit
        notary religion research security tax_advisor telecommunication travel_agent
        water_utility
    """,
    "pet": """
        animal_boarding animal_shelter service shop veterinary
    """,
    "production": """
        beekeeper brewery cheese distillery factory pottery winery
    """,
    "rental": """
        bicycle boat car ski
    """,
    "service": """
        advertising beauty beauty.hairdresser beauty.massage beauty.spa beauty.tanning_salon
        beauty.tattoo blacksmith carpenter chimney_sweeper cleaning cleaning.dry_cleaning
        cleaning.laundry electrician estate_agent financial financial.bank
        financial.bureau_de_change financial.money_lender financial.money_transfer
        funeral_directors funeral_hall key_cutter locksmith metal_construction photographer
        shoemaker social_facility social_facility.clothers social_facility.day_care
        social_facility.food social_facility.nursing_home social_facility.retirement_home
        social_facility.shelter tailor taxi travel_agency vehicle vehicle.car_wash
        vehicle.charging_station vehicle.fuel vehicle.repair vehicle.repair.car
        vehicle.repair.motorcycle watchmaker
    """,
    "sport": """
        dive_centre dojo fishing fitness fitness.fitness_centre fitness.gym golf_course
        horse_riding ice_rink shooting sports_centre sports_hall stadium swimming_pool
    """,
}

#: Each category as the service writes it, such as ``healthcare.dentist``.
KINDS = tuple(f"{group}.{name}" for group, names in _GROUPS.items() for name in names.split())
