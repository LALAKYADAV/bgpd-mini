// Text format for a routing table, one route per line, produced from a real
// MRT table dump by tools/mrt_to_routes.py:
//
//   prefix|origin|as_path|next_hop|med|local_pref|communities|other_attrs
//   1.0.0.0/24|0|13335|198.32.124.1|-|-|13335:10 13335:19020|c0:20:0000...
//
//   origin       0=IGP 1=EGP 2=INCOMPLETE
//   as_path      space separated; an AS_SET is written {1,2,3}
//   med, lp      number or '-'
//   communities  space separated "high:low", may be empty
//   other_attrs  comma separated "flags:type:hexvalue" (hex flags/type), may be empty
#pragma once

#include <string_view>

#include "message.hpp"

namespace bgp {

bool parse_route_line(std::string_view line, Prefix& prefix, PathAttrs& attrs);

}  // namespace bgp
