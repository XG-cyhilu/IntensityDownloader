#include "ed2k/util/diag.hpp"

namespace ed2k {

const char* to_string(DiagLevel level) noexcept {
  switch(level){
    case DiagLevel::trace: return "trace";
    case DiagLevel::debug: return "debug";
    case DiagLevel::info:  return "info";
    case DiagLevel::warn:  return "warn";
    case DiagLevel::error: return "error";
    case DiagLevel::off:   return "off";
  }
  return "?";
}

DiagLevel parse_diag_level(std::string_view name, DiagLevel fallback) noexcept {
  if(name == "trace") return DiagLevel::trace;
  if(name == "debug") return DiagLevel::debug;
  if(name == "info")  return DiagLevel::info;
  if(name == "warn")  return DiagLevel::warn;
  if(name == "error") return DiagLevel::error;
  if(name == "off")   return DiagLevel::off;
  return fallback;
}

}
