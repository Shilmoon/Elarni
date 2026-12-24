package com.elarni

import org.json.JSONObject

/** A host as elarni-domain's importQuestion names it. [text] is the line that names it, always shown whole; [network] is the
 *  network form (xn--) of a name in another alphabet; [looksLike] is set when the name mixes alphabets and [text] is its
 *  network form. */
data class ImportAddress(val text: String, val network: String?, val looksLike: String?)

/** What a link adds and from which address, as elarni-domain's importQuestion decided it for every platform. The apps only
 *  show it. */
sealed interface ImportQuestion {
    data class Subscription(val address: ImportAddress) : ImportQuestion
    /** [count] servers at [addresses] and [more] others; [detail] is the protocol and the name of a single one, and [routing]
     *  comes with them. */
    data class Servers(val count: Int, val addresses: List<ImportAddress>, val more: Int, val detail: String?, val routing: Routing?) : ImportQuestion
    data class Routing(val name: String?) : ImportQuestion
    /** The link turns the routing profile off. */
    data object RoutingOff : ImportQuestion

    companion object {
        /** The question about [text], read without the network. The core reads the servers of a text that is no subscription or
         *  routing profile. Fails, before any question, for a text that adds nothing. */
        fun of(
            text: String,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
            importProfiles: (String) -> JSONObject = {
                PolicyRouting.importClientProfiles(it, policyGroupImportVersion = PolicyRouting.negotiatedGroupImportCapability())
            },
        ): ImportQuestion {
            val reply = domain("importQuestion", obj("text" to text))
            if (reply.string("kind") != "link") return decode(reply)
            val imported = importProfiles(text)
            return decode(domain("importQuestion", obj("text" to text, "profiles" to imported.opt("profiles"), "directives" to imported.opt("directives"))))
        }

        /** The question in the domain's [reply]; anything else is refused, so that no import is asked about in words that do not
         *  fit it. */
        internal fun decode(reply: JSONObject): ImportQuestion = strictReply("unsupported_profile") {
            fun addresses() = reply.getJSONArray("addresses").objects().map {
                ImportAddress(it.getString("text"), it.strictOptionalString("network"), it.strictOptionalString("looksLike"))
            }
            when (reply.string("kind")) {
                "subscription" -> Subscription(addresses().single())
                "servers" -> Servers(reply.getInt("count"), addresses(), reply.getInt("more"), reply.strictOptionalString("detail"),
                    reply.optJSONObject("routing")?.let { Routing(it.strictOptionalString("name")) })
                "routing" -> Routing(reply.strictOptionalString("name"))
                "routingOff" -> RoutingOff
                else -> throw AppFailure("unsupported_profile")
            }
        }
    }
}
