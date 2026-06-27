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

#include "screenclient_fuzzer.h"

#include <memory>

#include "axis_event.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "key_event.h"
#include "pointer_event.h"
#include "screen_client.h"
#include "screen_client_window_adapter.h"

namespace OHOS {
namespace DistributedHardware {
void ScreenClientFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    int32_t windowId = dataProvider.ConsumeIntegral<int32_t>();
    int32_t startX = dataProvider.ConsumeIntegral<int32_t>();
    int32_t startY = dataProvider.ConsumeIntegral<int32_t>();
    std::shared_ptr<WindowProperty> windowProperty = nullptr;

    (void)ScreenClient::GetInstance().AddWindow(windowProperty);
    (void)ScreenClient::GetInstance().ShowWindow(windowId);
    (void)ScreenClient::GetInstance().HideWindow(windowId);
    (void)ScreenClient::GetInstance().MoveWindow(windowId, startX, startY);
    (void)ScreenClient::GetInstance().GetSurface(windowId);
    (void)ScreenClient::GetInstance().RemoveWindow(windowId);
    (void)ScreenClient::GetInstance().DestroyAllWindow();

    (void)ScreenClientWindowAdapter::GetInstance().CreateWindow(windowProperty, windowId);
    (void)ScreenClientWindowAdapter::GetInstance().ShowWindow(windowId);
    (void)ScreenClientWindowAdapter::GetInstance().HideWindow(windowId);
    (void)ScreenClientWindowAdapter::GetInstance().MoveWindow(windowId, startX, startY);
    (void)ScreenClientWindowAdapter::GetInstance().RemoveWindow(windowId);
    (void)ScreenClientWindowAdapter::GetInstance().DestroyAllWindow();

    ScreenClientInputEventListener listener;
    std::shared_ptr<MMI::PointerEvent> pointerEvent = nullptr;
    std::shared_ptr<MMI::KeyEvent> keyEvent = nullptr;
    std::shared_ptr<MMI::AxisEvent> axisEvent = nullptr;
    (void)listener.OnInputEvent(pointerEvent);
    (void)listener.OnInputEvent(keyEvent);
    (void)listener.OnInputEvent(axisEvent);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenClientFuzzTest(data, size);
    return 0;
}
