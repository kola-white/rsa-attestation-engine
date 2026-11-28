#!/usr/bin/env ruby
# Generates an isolated copy with a dedicated synthetic app identity. CocoaPods
# supplies xcodeproj; the original project and installed app are not overwritten.
require 'xcodeproj'
require 'fileutils'
root=File.expand_path('../..',__dir__)
ios=File.join(root,'apps/evt-ui-expo/ios')
destination=File.join(ios,'CveraStage4EPhysical.xcodeproj')
abort 'Refusing to overwrite an existing generated test project' if File.exist?(destination)
FileUtils.cp_r(File.join(ios,'Cvera.xcodeproj'),destination)
project=Xcodeproj::Project.open(destination)
app=project.targets.find{|t|t.name=='Cvera'} or abort 'Expected app target missing'
plist=File.join(ios,'CveraStage4EAcceptance.plist')
abort 'Refusing to overwrite test plist' if File.exist?(plist)
info=Xcodeproj::Plist.read_from_path(File.join(ios,'Cvera/Info.plist'))
info['CFBundleDisplayName']='Cvera Stage4E Test'
info['NSLocalNetworkUsageDescription']='Load the isolated synthetic development bundle from your Mac. No production API is used.'
info['UIApplicationSceneManifest']={'UIApplicationSupportsMultipleScenes'=>false,'UISceneConfigurations'=>{'UIWindowSceneSessionRoleApplication'=>[{'UISceneConfigurationName'=>'Cvera','UISceneClassName'=>'UIWindowScene','UISceneDelegateClassName'=>'$(PRODUCT_MODULE_NAME).CveraSceneDelegate'}]}}
scene=project.main_group.new_file(File.join(root,'apps/evt-ui-expo/native-support/CveraSceneDelegate.swift'))
app.source_build_phase.add_file_reference(scene)
info['CFBundleURLTypes']=[{'CFBundleURLSchemes'=>['exp+cvera-stage4e-test']}]
Xcodeproj::Plist.write_to_path(info,plist)
app.build_configurations.each do |c|
 c.build_settings['PRODUCT_BUNDLE_IDENTIFIER']='app.cvera.stage4e-acceptance'
 c.build_settings['INFOPLIST_FILE']='CveraStage4EAcceptance.plist'
 c.build_settings['CODE_SIGN_STYLE']='Automatic'
end
target=project.new_target(:ui_test_bundle,'Stage4EDeviceUITests',:ios,'15.1')
source=project.main_group.new_file(File.join(root,'tests/native/Stage4EDeviceUITests.swift'))
target.source_build_phase.add_file_reference(source)
target.build_configurations.each do |c|
 c.build_settings['PRODUCT_NAME']='Stage4EDeviceUITests'
 c.build_settings['PRODUCT_MODULE_NAME']='Stage4EDeviceUITests'
 c.build_settings['MACH_O_TYPE']='mh_bundle'
 c.build_settings['WRAPPER_EXTENSION']='xctest'
 c.build_settings['SWIFT_VERSION']='5.0'
 c.build_settings['GENERATE_INFOPLIST_FILE']='YES'
 c.build_settings['PRODUCT_BUNDLE_IDENTIFIER']='app.cvera.stage4e-acceptance.uitests'
 c.build_settings['TEST_TARGET_NAME']='Cvera'
 c.build_settings['CODE_SIGN_STYLE']='Automatic'
end
project.root_object.attributes['TargetAttributes']||={}
project.root_object.attributes['TargetAttributes'][target.uuid]={'TestTargetID'=>app.uuid}
target.add_dependency(app)
project.save
scheme=Xcodeproj::XCScheme.new
scheme.add_build_target(app)
scheme.add_build_target(target)
scheme.add_test_target(target)
scheme.set_launch_target(app)
scheme.test_action.build_configuration='Debug'
if ENV['CVERA_STAGE4E_DEVICE_URL']
 scheme.test_action.environment_variables=Xcodeproj::XCScheme::EnvironmentVariables.new([{key:'CVERA_STAGE4E_DEVICE_URL',value:ENV['CVERA_STAGE4E_DEVICE_URL'],enabled:true}])
end
scheme.save_as(destination,'Stage4EPhysical',true)
workspace=File.join(ios,'CveraStage4EPhysical.xcworkspace')
abort 'Refusing to overwrite test workspace' if File.exist?(workspace)
ws=Xcodeproj::Workspace.new(nil)
ws<<'CveraStage4EPhysical.xcodeproj'
ws<<'Pods/Pods.xcodeproj'
ws.save_as(workspace)
puts "Prepared synthetic app and XCUITest workspace: #{workspace}"
