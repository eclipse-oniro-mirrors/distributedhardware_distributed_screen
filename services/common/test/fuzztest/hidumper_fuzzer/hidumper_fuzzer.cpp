/*
 * Copyright (c) 2026 The OpenHarmony Project Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hidumper_fuzzer.h"

#include <string>
#include <vector>

#include "dscreen_hidumper.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_STRING_SIZE = 128;

enum ArgsType : uint8_t {
    ARG_TYPE_EMPTY,
    ARG_TYPE_HELP,
    ARG_TYPE_STOP_DUMP,
    ARG_TYPE_SINGLE_RANDOM,
    ARG_TYPE_DOUBLE_RANDOM,
};

std::vector<std::string> BuildArgs(FuzzedDataProvider &dataProvider)
{
    std::vector<std::string> args;
    uint8_t argType = dataProvider.ConsumeIntegralInRange<uint8_t>(ARG_TYPE_EMPTY, ARG_TYPE_DOUBLE_RANDOM);
    switch (argType) {
        case ARG_TYPE_EMPTY:
            break;
        case ARG_TYPE_HELP:
            args.push_back("-h");
            break;
        case ARG_TYPE_STOP_DUMP:
            args.push_back("--stopdump");
            break;
        case ARG_TYPE_SINGLE_RANDOM:
            args.push_back(dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE));
            break;
        default:
            args.push_back(dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE));
            args.push_back(dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE));
            break;
    }
    return args;
}
}

void DscreenHidumperFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::string result;
    DscreenHidumper &hidumper = DscreenHidumper::GetInstance();
    std::vector<std::string> args = BuildArgs(dataProvider);
    (void)hidumper.Dump(args, result);
    (void)hidumper.GetFlagStatus();
    hidumper.SetFlagFalse();
    (void)hidumper.GetFileFlag();
    hidumper.SetFileFlagFalse();
    hidumper.SetFileFlagTrue();
    (void)hidumper.GetReDumpFlag();
    hidumper.SetReDumpFlagFalse();
    hidumper.SetReDumpFlagTrue();
    (void)hidumper.GetTransReDumpFlag();
    hidumper.SetTransReDumpFlagFalse();
    hidumper.SetTransReDumpFlagTrue();
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DscreenHidumperFuzzTest(data, size);
    return 0;
}
