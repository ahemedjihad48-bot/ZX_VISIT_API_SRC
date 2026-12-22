package com.zx.visit.model

data class RegionItem(
    val code: String,
    val name: String,
    val flag: String
)

object RegionCatalog {
    val items = listOf(
        RegionItem("AUTO", "Auto Detect", "🌐"),
        RegionItem("BD", "Bangladesh", "🇧🇩"),
        RegionItem("IND", "India", "🇮🇳"),
        RegionItem("SG", "Singapore", "🇸🇬"),
        RegionItem("ID", "Indonesia", "🇮🇩"),
        RegionItem("PK", "Pakistan", "🇵🇰"),
        RegionItem("BR", "Brazil", "🇧🇷"),
        RegionItem("TH", "Thailand", "🇹🇭"),
        RegionItem("VN", "Vietnam", "🇻🇳"),
        RegionItem("ME", "Middle East", "🇸🇦")
    )

    val serverRegions = items.filter { it.code != "AUTO" }
}
